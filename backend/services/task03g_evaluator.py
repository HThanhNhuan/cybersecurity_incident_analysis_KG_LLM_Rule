"""Task 03G Recovered Shared Evaluator & Version-Consistent Canonicalization (Gates 1A, 1B, 1C, 1E).

Zero LLM calls inside this module. Used identically by deterministic offline
test fixtures, 48-cell preflight/witnesses, and authorized live execution.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from itertools import combinations
from typing import Any, Dict, List, Optional, Set, Tuple

from backend.detection_spec.context_models import (
    ContextEvidenceItem,
    ContextTicketSummary,
    DetectionGenerationContext,
)
from backend.detection_spec.detection_spec_models import DetectionSpecification, ValidationStatus
from backend.services.task03g_validator import Task03GDetectionSpecValidator
from backend.detection_spec.gsel_v2 import (
    ALLOWED_LOGSOURCE_FIELDS,
    BehavioralHypothesisCandidate,
    GselV2GroundingBundle,
    materialize_gsel_v2_candidates,
)
from backend.detection_spec.task01_semantic_refinement import (
    _canonical_predicate_key,
    audit_narrative_claims,
    plat_is_sensitive,
)
from backend.detection_spec.task03_claim_reconciliation import verify_selected_graph_provenance
from backend.detection_spec.typed_predicate_grounding_c0_v2 import (
    _CONTRADICTORY_LOGSOURCE_OBJECTIVE_MARKERS,
    _ast_to_dnf,
    _check_operator_entailment,
    _collect_ast_identifiers,
    _count_ast_nodes,
    MAX_AST_NODES,
    MAX_DNF_CLAUSES,
)
from backend.rule_execution.predicate_evaluator import ConditionSyntaxError, parse_condition
from backend.rule_generation.sigma_compiler import DeterministicSigmaCompiler
from backend.rule_generation.sigma_models import SigmaCompilationStatus
from backend.rule_validation.pysigma_adapter import PySigmaAdapter
from backend.services.task03e_recovery import _PROSE_STOPWORDS
from backend.services.task03g_claim_reconciliation import reconcile_task03g_claims

TASK03G_VERSION = "task03g_recovery_v1"
KNOWN_VERIFICATION_REQUIREMENTS = {
    "MUST_PAIR_WITH_COMMAND_OR_TARGET_PREDICATE",
    "MUST_PAIR_WITH_IMAGE_PREDICATE_IN_SAME_OBSERVATION",
}


def _normalized_objective_token_match_g(tok: str, obj_text: str) -> bool:
    """Gate 1B4: Strict boundary-aware lexical matching (no unconditional substring bypass)."""
    raw = str(tok or "").strip().lower()
    if not raw or not obj_text:
        return False

    # 1. CLI flags (/enc, -decode, /s): require flag boundary
    if raw.startswith("/") or raw.startswith("-"):
        return bool(re.search(rf"(?:^|[\s`'\"(]){re.escape(raw)}(?=$|[\s`'\",.;:)])", obj_text))

    # 2. Executable basename (\powershell.exe -> powershell): require word boundary
    clean = raw.replace("\\", " ").replace("/", " ").strip()
    if clean.endswith(".exe") and len(clean) > 4:
        stem = clean[:-4]
        if len(stem) >= 4:
            return bool(re.search(rf"\b{re.escape(stem)}(?:\.exe)?\b", obj_text))
        return bool(re.search(rf"\b{re.escape(clean)}\b", obj_text))

    # 3. Multi-segment paths (\CurrentVersion\Run, \Start Menu\Programs\Startup\): trailing meaningful segment at word boundary
    if "\\" in raw or "/" in raw:
        parts = [p for p in re.split(r"[\\/]+", raw) if p and p not in _PROSE_STOPWORDS]
        if parts:
            tail = parts[-1]
            if len(tail) >= 3 and re.search(rf"\b{re.escape(tail)}\b", obj_text):
                return True
        return False

    # 4. Behavioral extensions (.hta, .sct, .dll) or URL schemes (https://)
    if raw.startswith(".") or "://" in raw:
        return bool(re.search(rf"(?<![a-z0-9_]){re.escape(raw)}(?![a-z0-9_])", obj_text))

    # 5. General command phrases / words: require word boundaries
    if len(clean) >= 3:
        return bool(re.search(rf"\b{re.escape(clean)}\b", obj_text))
    return False


def verify_task03g_c0(*, ticket: Dict[str, Any], spec_dict: Dict[str, Any], gsel_bundle: Any) -> Dict[str, Any]:
    """Gate 1B: Fail-closed C0 verification with boundary-aware objective check, unknown-req rejection, and unused-selection check."""
    if not str(spec_dict.get("detection_objective") or "").strip() or not str(ticket.get("description") or "").strip():
        return {"c0_version": TASK03G_VERSION, "atomic_support": False, "branch_support": False, "incident_applicable": False, "c0_accepted": False, "c0_violations": [{"code": "MISSING_DETECTION_OBJECTIVE"}], "branch_traces": []}

    ls_cat = str((spec_dict.get("log_source") or {}).get("category") or "")
    if ls_cat != gsel_bundle.logsource_category:
        return {"c0_version": TASK03G_VERSION, "atomic_support": False, "branch_support": False, "incident_applicable": False, "c0_accepted": False, "c0_violations": [{"code": "LOGSOURCE_INCOMPATIBILITY"}], "branch_traces": []}

    if spec_dict.get("filter_conditions"):
        return {"c0_version": TASK03G_VERSION, "atomic_support": False, "branch_support": False, "incident_applicable": False, "c0_accepted": False, "c0_violations": [{"code": "UNVERIFIED_FILTER_CONDITION_IN_C0"}], "branch_traces": []}

    cand_by_id = {h.candidate_id: h for h in gsel_bundle.behavioral_hypotheses}
    obs_by_id = {str(o.get("evidence_id") or ""): o for o in gsel_bundle.observed_facts}
    ref_ids = {str(r.get("evidence_id") or r.get("node_id") or "") for r in gsel_bundle.reference_guidance}

    raw_sels = spec_dict.get("selection_conditions") or []
    if not raw_sels:
        return {"c0_version": TASK03G_VERSION, "atomic_support": False, "branch_support": False, "incident_applicable": False, "c0_accepted": False, "c0_violations": [{"code": "NO_SELECTIONS"}], "branch_traces": []}

    sel_map: Dict[str, Any] = {}
    seen_sids: Set[str] = set()
    for s in raw_sels:
        sid = str(s.get("selection_id") or "")
        if not sid or sid in seen_sids:
            return {"c0_version": TASK03G_VERSION, "atomic_support": False, "branch_support": False, "incident_applicable": False, "c0_accepted": False, "c0_violations": [{"code": "DUPLICATE_OR_EMPTY_SELECTION_ID"}], "branch_traces": []}
        seen_sids.add(sid)
        cand = cand_by_id.get(sid)
        if not cand:
            return {"c0_version": TASK03G_VERSION, "atomic_support": False, "branch_support": False, "incident_applicable": False, "c0_accepted": False, "c0_violations": [{"code": "UNGROUNDED_CANDIDATE"}], "branch_traces": []}
        if str(s.get("field")) != cand.field or str(s.get("operator")) != cand.operator or str(s.get("value")) != cand.value:
            return {"c0_version": TASK03G_VERSION, "atomic_support": False, "branch_support": False, "incident_applicable": False, "c0_accepted": False, "c0_violations": [{"code": "CANDIDATE_TAMPERING_DETECTED"}], "branch_traces": []}
        eids = list(s.get("evidence_ids") or [])
        if cand.observed_source_ref not in eids or cand.reference_knowledge_id not in eids or cand.observed_source_ref not in obs_by_id or cand.reference_knowledge_id not in ref_ids:
            return {"c0_version": TASK03G_VERSION, "atomic_support": False, "branch_support": False, "incident_applicable": False, "c0_accepted": False, "c0_violations": [{"code": "PROVENANCE_MISMATCH_OR_TAMPERED"}], "branch_traces": []}
        obs_val = str((obs_by_id[cand.observed_source_ref].get("normalized_fields") or {}).get(cand.field) or "")
        if not _check_operator_entailment(cand.operator, cand.value, obs_val):
            return {"c0_version": TASK03G_VERSION, "atomic_support": False, "branch_support": False, "incident_applicable": False, "c0_accepted": False, "c0_violations": [{"code": "OBSERVED_ENTAILMENT_FAILED"}], "branch_traces": []}
        if getattr(cand, "verification_status", "ELIGIBLE") == "PENDING_REVIEW" or getattr(cand, "support_strength", "") == "UNVERIFIED_BEHAVIORAL_HYPOTHESIS":
            return {"c0_version": TASK03G_VERSION, "atomic_support": False, "branch_support": False, "incident_applicable": False, "c0_accepted": False, "c0_violations": [{"code": "PENDING_REVIEW_CANDIDATE_CANNOT_BE_ACCEPTED"}], "branch_traces": []}
        unknown_reqs = sorted(set(cand.verification_requirements or []) - KNOWN_VERIFICATION_REQUIREMENTS)
        if unknown_reqs:
            return {"c0_version": TASK03G_VERSION, "atomic_support": False, "branch_support": False, "incident_applicable": False, "c0_accepted": False, "c0_violations": [{"code": "UNKNOWN_VERIFICATION_REQUIREMENT", "unknown_requirements": unknown_reqs}], "branch_traces": []}
        sel_map[sid] = cand

    try:
        ast = parse_condition(str(spec_dict.get("condition") or ""))
        if _count_ast_nodes(ast) > MAX_AST_NODES:
            raise ValueError("CONDITION_COMPLEXITY_BOUND_EXCEEDED")
        ast_ids = set(_collect_ast_identifiers(ast))
        unknown = sorted(ast_ids - seen_sids)
        if unknown:
            return {"c0_version": TASK03G_VERSION, "atomic_support": True, "branch_support": False, "incident_applicable": False, "c0_accepted": False, "c0_violations": [{"code": "UNKNOWN_CONDITION_IDENTIFIER", "unknown_identifiers": unknown}], "branch_traces": []}
        unused = sorted(seen_sids - ast_ids)
        if unused:
            return {"c0_version": TASK03G_VERSION, "atomic_support": True, "branch_support": False, "incident_applicable": False, "c0_accepted": False, "c0_violations": [{"code": "UNUSED_SELECTION_IN_CONDITION", "unused_selections": unused}], "branch_traces": []}
        dnf_branches = _ast_to_dnf(ast, max_clauses=MAX_DNF_CLAUSES)
    except (ConditionSyntaxError, ValueError) as exc:
        return {"c0_version": TASK03G_VERSION, "atomic_support": True, "branch_support": False, "incident_applicable": False, "c0_accepted": False, "c0_violations": [{"code": "INVALID_CONDITION", "reason": str(exc)}], "branch_traces": []}

    branch_traces: List[Dict[str, Any]] = []
    violations: List[Dict[str, Any]] = []
    for b_idx, branch in enumerate(dnf_branches):
        obs_refs = {sel_map[sid].observed_source_ref for sid in branch}
        if len(obs_refs) != 1:
            violations.append({"code": "CROSS_OBSERVATION_CONJUNCTION_UNSUPPORTED", "branch_index": b_idx})
            branch_traces.append({"branch_index": b_idx, "supported": False})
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
            branch_traces.append({"branch_index": b_idx, "supported": False})
        else:
            branch_traces.append({"branch_index": b_idx, "observed_ref": next(iter(obs_refs)), "selections": list(branch), "supported": True})

    branch_support = len(violations) == 0 and bool(branch_traces)
    obj_text = str(spec_dict.get("detection_objective") or "").strip().lower()
    contra_markers = _CONTRADICTORY_LOGSOURCE_OBJECTIVE_MARKERS.get(ls_cat, ())
    contradictory_obj = any(m in obj_text for m in contra_markers)
    if contradictory_obj:
        violations.append({"code": "OBJECTIVE_LOGSOURCE_INCOMPATIBILITY"})
    obj_compatible = bool(obj_text) and not contradictory_obj and ls_cat in ("process_creation", "registry_event", "file_event", "dns_query", "network_connection")
    # Per-branch lexical objective compatibility: every DNF branch must have >=1 token overlap with obj_text
    if dnf_branches:
        has_obj_overlap = all(
            any(_normalized_objective_token_match_g(sel_map[sid].value, obj_text) for sid in branch)
            for branch in dnf_branches
        )
    else:
        has_obj_overlap = False
    objective_compatibility_status = "GROUNDED_LEXICAL_OVERLAP" if (obj_compatible and has_obj_overlap) else ("INCOMPATIBLE" if not obj_compatible else "PENDING_REVIEW")
    incident_applicable = branch_support and obj_compatible and (objective_compatibility_status == "GROUNDED_LEXICAL_OVERLAP")
    if objective_compatibility_status == "PENDING_REVIEW":
        violations.append({"code": "OBJECTIVE_COMPATIBILITY_PENDING_REVIEW"})

    return {
        "c0_version": TASK03G_VERSION,
        "atomic_support": True,
        "branch_support": branch_support,
        "incident_applicable": incident_applicable,
        "c0_accepted": incident_applicable,
        "objective_compatibility_status": objective_compatibility_status,
        "c0_violations": violations,
        "branch_traces": branch_traces,
    }


def canonicalize_task03g_spec(
    *,
    ticket: Dict[str, Any],
    spec_dict: Dict[str, Any],
    gsel_bundle: GselV2GroundingBundle,
    validator_context: DetectionGenerationContext,
) -> Dict[str, Any]:
    """Gate 1A: Version-consistent DNF canonicalizer running verify_task03g_c0 BEFORE and AFTER canonicalization."""
    c0_orig = verify_task03g_c0(ticket=ticket, spec_dict=spec_dict, gsel_bundle=gsel_bundle)
    if not c0_orig["c0_accepted"]:
        return {
            "status": "SKIPPED_ORIGINAL_C0_REJECTED",
            "c0_original": c0_orig,
            "c0_post": None,
            "canonical_spec_dict": None,
            "equivalence_verified": False,
            "revalidated": False,
        }

    ls_cat = str((spec_dict.get("log_source") or {}).get("category") or "")
    platform = str(ticket.get("platform") or "").strip()
    sel_by_id = {str(s["selection_id"]): s for s in (spec_dict.get("selection_conditions") or [])}
    cand_by_id = {h.candidate_id: h for h in gsel_bundle.behavioral_hypotheses}
    dnf_branches = _ast_to_dnf(parse_condition(str(spec_dict.get("condition") or "")))

    canon_preds: Dict[Tuple[str, str, str, str, str], Dict[str, Any]] = {}
    orig_sid_to_canon_sid: Dict[str, str] = {}
    pred_prov_map: Dict[str, Dict[str, Any]] = {}
    canon_hyps: List[BehavioralHypothesisCandidate] = []

    for sid, sel in sel_by_id.items():
        ckey_base = _canonical_predicate_key(sel, platform=platform, logsource_category=ls_cat)
        if ckey_base is None:
            return {"status": "UNCHANGED_UNSUPPORTED_EQUIVALENCE", "c0_original": c0_orig, "c0_post": None, "canonical_spec_dict": None, "equivalence_verified": False, "revalidated": False}
        orig_cand = cand_by_id[sid]
        # Preserve observation-specific provenance so distinct observations are never conflated
        ckey = (*ckey_base, orig_cand.observed_source_ref)
        if ckey not in canon_preds:
            csid = "can_" + hashlib.sha256("|".join(ckey).encode("utf-8")).hexdigest()[:10]
            canon_preds[ckey] = {
                "selection_id": csid,
                "field": sel["field"],
                "operator": sel["operator"],
                "value": sel["value"],
                "evidence_ids": list(sel.get("evidence_ids") or []),
            }
            pred_prov_map[csid] = {
                "canonical_key": list(ckey),
                "original_selection_ids": [sid],
                "original_evidence_ids": list(sel.get("evidence_ids") or []),
            }
            canon_hyps.append(orig_cand.model_copy(update={"candidate_id": csid}))
        else:
            csid = canon_preds[ckey]["selection_id"]
            if canon_preds[ckey]["field"] != sel["field"] and plat_is_sensitive(platform):
                return {"status": "UNCHANGED_DISTINCT_FIELD_MAPPING", "c0_original": c0_orig, "c0_post": None, "canonical_spec_dict": None, "equivalence_verified": False, "revalidated": False}
            canon_preds[ckey]["evidence_ids"] = sorted(set(canon_preds[ckey]["evidence_ids"]) | set(sel.get("evidence_ids") or []))
            pred_prov_map[csid]["original_selection_ids"].append(sid)
            pred_prov_map[csid]["original_evidence_ids"] = sorted(set(pred_prov_map[csid]["original_evidence_ids"]) | set(sel.get("evidence_ids") or []))
        orig_sid_to_canon_sid[sid] = csid

    orig_witness_by_idx = {bt["branch_index"]: bt for bt in (c0_orig.get("branch_traces") or [])}
    canon_branches: List[Tuple[str, ...]] = []
    branch_prov_map: List[Dict[str, Any]] = []
    seen_branch_sets: Dict[Tuple[str, ...], int] = {}

    for b_idx, br in enumerate(dnf_branches):
        c_set = tuple(sorted({orig_sid_to_canon_sid[sid] for sid in br}))
        witness = {"original_branch_index": b_idx, "original_selections": list(br), "observed_ref": orig_witness_by_idx.get(b_idx, {}).get("observed_ref")}
        if c_set not in seen_branch_sets:
            seen_branch_sets[c_set] = len(canon_branches)
            canon_branches.append(c_set)
            branch_prov_map.append({"canonical_branch_index": len(canon_branches) - 1, "canonical_selections": list(c_set), "original_branch_witnesses": [witness]})
        else:
            branch_prov_map[seen_branch_sets[c_set]]["original_branch_witnesses"].append(witness)

    group_exprs = [
        " and ".join(cb) if len(cb) == 1 else (f"({' and '.join(cb)})" if len(canon_branches) > 1 else " and ".join(cb))
        for cb in canon_branches
    ]
    canon_cond = " or ".join(group_exprs)
    canon_sels = list(canon_preds.values())

    orig_dnf_sets = {frozenset(orig_sid_to_canon_sid[sid] for sid in br) for br in dnf_branches}
    new_dnf_sets = {frozenset(cb) for cb in canon_branches}
    try:
        reparsed_sets = {frozenset(br) for br in _ast_to_dnf(parse_condition(canon_cond))}
        structural_equiv_ok = (orig_dnf_sets == new_dnf_sets) and (reparsed_sets == new_dnf_sets)
    except Exception:
        structural_equiv_ok = False

    truth_table_ok = True
    canon_sids = [s["selection_id"] for s in canon_sels]
    if structural_equiv_ok and len(canon_sids) <= 10:
        for mask in range(1 << len(canon_sids)):
            true_set = {canon_sids[i] for i in range(len(canon_sids)) if (mask >> i) & 1}
            if any(br.issubset(true_set) for br in orig_dnf_sets) != any(br.issubset(true_set) for br in new_dnf_sets):
                truth_table_ok = False
                break

    if not (structural_equiv_ok and truth_table_ok):
        return {"status": "EQUIVALENCE_VERIFICATION_FAILED", "c0_original": c0_orig, "c0_post": None, "canonical_spec_dict": None, "equivalence_verified": False, "revalidated": False}

    canon_spec = json.loads(json.dumps(spec_dict))
    canon_spec["selection_conditions"] = canon_sels
    canon_spec["condition"] = canon_cond
    canon_spec["evidence_ids"] = sorted({eid for s in canon_sels for eid in s["evidence_ids"]})
    canon_spec["required_fields"] = sorted({s["field"] for s in canon_sels})

    # Post-canonicalization C0 revalidation (Gate 1A)
    canon_bundle = gsel_bundle.model_copy(update={"behavioral_hypotheses": canon_hyps})
    c0_post = verify_task03g_c0(ticket=ticket, spec_dict=canon_spec, gsel_bundle=canon_bundle)
    if not c0_post["c0_accepted"]:
        return {
            "status": "POST_CANONICALIZATION_C0_REJECTED",
            "c0_original": c0_orig,
            "c0_post": c0_post,
            "canonical_spec_dict": None,
            "equivalence_verified": True,
            "revalidated": False,
        }

    spec_obj = DetectionSpecification.model_validate(canon_spec)
    val_status, val_msgs, val_conf, _ = Task03GDetectionSpecValidator().validate_detailed(spec_obj, validator_context)
    canon_spec["validation_status"] = val_status.value
    canon_spec["validated_confidence"] = val_conf
    revalidated = val_status == ValidationStatus.VERIFIED

    return {
        "status": "CANONICALIZED_AND_REVALIDATED" if revalidated else "REVALIDATION_FAILED",
        "c0_original": c0_orig,
        "c0_post": c0_post,
        "validator_messages": list(val_msgs or []),
        "original_predicate_count": len(sel_by_id),
        "canonical_predicate_count": len(canon_sels),
        "original_branch_count": len(dnf_branches),
        "canonical_branch_count": len(canon_branches),
        "predicate_provenance_map": pred_prov_map,
        "branch_provenance_map": branch_prov_map,
        "canonical_spec_dict": canon_spec if revalidated else None,
        "equivalence_verified": True,
        "revalidated": revalidated,
    }


def _build_val_ctx(ticket: Dict[str, Any], fus: Dict[str, Any], prefix: str) -> DetectionGenerationContext:
    ls_cat = ticket["logsource_category"]
    allowed_fields = sorted(ALLOWED_LOGSOURCE_FIELDS.get(ls_cat, set()))
    ev_items: List[ContextEvidenceItem] = []
    for obs in fus["observed_facts"]:
        nf = obs.get("normalized_fields") or {}
        ev_items.append(
            ContextEvidenceItem(
                evidence_id=obs["evidence_id"],
                evidence_role="observation",
                evidence_type="observation",
                source="structured_telemetry",
                normalized_value=str(nf.get("CommandLine") or nf.get("QueryName") or nf.get("Image") or ""),
                raw_value=json.dumps(nf, ensure_ascii=False)[:480],
                context=f"logsource={obs.get('logsource_category')}",
            )
        )
    for r in fus["reference_guidance"]:
        ev_items.append(
            ContextEvidenceItem(
                evidence_id=r["evidence_id"],
                evidence_role="reference_knowledge",
                evidence_type=r["record_kind"],
                source=r.get("source") or "shared_catalog_v2",
                normalized_value=str(r.get("canonical_text") or "")[:480],
                raw_value=str(r.get("canonical_text") or "")[:480],
                context=f"origin={r.get('retrieval_origin')}",
                candidate_origin="GRAPH_DISCOVERED" if r.get("retrieval_origin") == "GRAPH_DISCOVERED" else "FLAT",
            )
        )
    return DetectionGenerationContext(
        ticket=ContextTicketSummary(ticket_id=ticket["case_id"], title=ticket["title"], description=ticket["description"], source="alert_replay"),
        evidence_bundle_summary={"evidence_bundle_id": f"{prefix}-{ticket['case_id']}"},
        evidence_items=ev_items,
        detection_context={
            "required_log_sources": [ls_cat],
            "platforms": [ticket.get("platform", "windows")],
            "required_fields": allowed_fields,
            "category_allowed_fields": {ls_cat: allowed_fields},
        },
    )


def evaluate_task03g_downstream(
    *,
    ticket: Dict[str, Any],
    fus: Dict[str, Any],
    gsel_bundle: GselV2GroundingBundle,
    alias_maps: Dict[str, Any],
    decision_content_str: str,
    validate_and_resolve_fn: Any,
    attrs: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Gate 1C: Shared 14-stage downstream evaluator for both synthetic fixtures and live responses."""
    res: Dict[str, Any] = {
        "overall_status": "FAILED",
        "failure_category": None,
        "decision_valid": False,
        "abstained": False,
        "materialization_status": "NOT_RUN",
        "c0_accepted": False,
        "objective_screening_status": "NOT_RUN",
        "narrative_audit_status": "NOT_RUN",
        "canonicalization_status": "NOT_RUN",
        "validator_status": "NOT_RUN",
        "compilation_status": "NOT_RUN",
        "pysigma_status": "NOT_RUN",
        "orig_predicate_count": 0,
        "orig_branch_count": 0,
        "canonical_predicate_count": 0,
        "canonical_branch_count": 0,
        "selected_predicates": [],
        "graph_provenance": {"graph_supported_selected_count": 0, "graph_supported_compiled_count": 0},
        "llm_cited_graph_evidence_ids": [],
        "sigma_yaml": None,
        "final_spec_dict": None,
        "errors": [],
    }

    dec = validate_and_resolve_fn(content_str=decision_content_str, alias_maps=alias_maps)
    parsed_or_raw = dec["parsed"].model_dump() if dec.get("parsed") else dec.get("raw_obj")
    if isinstance(parsed_or_raw, dict):
        res["narrative_audit"] = audit_narrative_claims(llm_decision=parsed_or_raw, observed_records=fus["observed_facts"], reference_records=fus["reference_guidance"])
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
    res["llm_cited_graph_evidence_ids"] = dec["resolved_graph_evidence_ids"]
    if parsed.abstain:
        res["abstained"] = True
        res["overall_status"] = "ABSTAINED"
        res["materialization_status"] = "ABSTAINED"
        res["compilation_status"] = "ABSTAINED"
        return res

    # Gate 1E: Compute selected predicates & graph provenance BEFORE any early return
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
        evidence_bundle_id=f"task03g_{ticket['case_id']}",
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
    res["orig_predicate_count"] = len(spec_dict.get("selection_conditions") or [])
    res["orig_branch_count"] = len(_ast_to_dnf(parse_condition(spec_dict["condition"])))

    c0_res = verify_task03g_c0(ticket=ticket, spec_dict=spec_dict, gsel_bundle=gsel_bundle)
    res["c0_accepted"] = bool(c0_res.get("c0_accepted"))
    res["c0_result"] = c0_res
    if not res["c0_accepted"]:
        res["failure_category"] = "C0_REJECTED"
        res["overall_status"] = "C0_REJECTED"
        res["errors"] = [str(v) for v in (c0_res.get("c0_violations") or [])]
        return res

    recon = reconcile_task03g_claims(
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
    if recon["status"] == "PENDING_REVIEW":
        res["failure_category"] = "OBJECTIVE_CONSISTENCY_PENDING_REVIEW"
        res["overall_status"] = "OBJECTIVE_CONSISTENCY_PENDING_REVIEW"
        res["errors"] = recon["unresolved_required_claims"]
        return res

    val_ctx = _build_val_ctx(ticket, fus, "task03g")
    canon_res = canonicalize_task03g_spec(ticket=ticket, spec_dict=spec_dict, gsel_bundle=gsel_bundle, validator_context=val_ctx)
    res["canonicalization_status"] = canon_res["status"]
    res["canonicalization"] = {k: v for k, v in canon_res.items() if k != "canonical_spec_dict"}
    final_spec_dict = canon_res.get("canonical_spec_dict")
    if not canon_res.get("equivalence_verified") or not canon_res.get("revalidated") or not final_spec_dict:
        res["failure_category"] = "CANONICALIZATION_FAILED"
        res["overall_status"] = "CANONICALIZATION_FAILED"
        res["errors"] = list(canon_res.get("validator_messages") or [canon_res["status"]])
        return res

    res["canonical_predicate_count"] = canon_res["canonical_predicate_count"]
    res["canonical_branch_count"] = canon_res["canonical_branch_count"]

    spec_obj = DetectionSpecification.model_validate(final_spec_dict)
    v_st, val_msgs, val_conf, _ = Task03GDetectionSpecValidator().validate_detailed(spec_obj, val_ctx)
    spec_obj.validation_status = v_st
    spec_obj.validation_messages = val_msgs
    spec_obj.validated_confidence = val_conf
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


def evaluate_task03g_feasibility(
    *,
    ticket: Dict[str, Any],
    fus: Dict[str, Any],
    gsel_bundle: GselV2GroundingBundle,
    canonical_registry: Dict[str, Any],
) -> Dict[str, Any]:
    """Gate 1B/1F: Bounded deterministic feasibility & downstream compilation witness evaluator."""
    ls_cat = str(ticket.get("logsource_category") or "")
    hyps = gsel_bundle.behavioral_hypotheses
    if ls_cat == "dns_query" and not hyps:
        return {
            "feasibility_class": "UNSUPPORTED_SEMANTICS",
            "structural_feasible": False,
            "grounding_feasible": False,
            "lexical_objective_compatible": False,
            "objective_compatible": False,
            "complete_c0_feasible": False,
            "minimum_behavioral_structure_satisfied": False,
            "semantic_objective_sufficiency": "NOT_ESTABLISHED",
            "downstream_compilation_eligible": False,
            "full_path_eligible": False,
            "search_strategy": "BOUNDED_PER_OBSERVATION_COMBINATIONS",
            "max_conjunction_size": 3,
            "combinations_evaluated": 0,
            "total_bounded_combinations": 0,
            "witness_found": False,
            "termination_reason": "EMPTY_DNS_REGISTRY",
            "bounded_search_complete": True,
            "global_search_complete": True,
            "witness": None,
            "direct_witness": None,
            "full_path_witness": None,
            "full_path_unresolved_claims": [],
            "blocker": "DNS statistical/DGA or host-listener semantics unsupported",
        }
    if not hyps:
        return {
            "feasibility_class": "EMPTY_REGISTRY",
            "structural_feasible": False,
            "grounding_feasible": False,
            "lexical_objective_compatible": False,
            "objective_compatible": False,
            "complete_c0_feasible": False,
            "minimum_behavioral_structure_satisfied": False,
            "semantic_objective_sufficiency": "NOT_ESTABLISHED",
            "downstream_compilation_eligible": False,
            "full_path_eligible": False,
            "search_strategy": "BOUNDED_PER_OBSERVATION_COMBINATIONS",
            "max_conjunction_size": 3,
            "combinations_evaluated": 0,
            "total_bounded_combinations": 0,
            "witness_found": False,
            "termination_reason": "EMPTY_CANDIDATE_REGISTRY",
            "bounded_search_complete": True,
            "global_search_complete": True,
            "witness": None,
            "direct_witness": None,
            "full_path_witness": None,
            "full_path_unresolved_claims": [],
            "blocker": "EMPTY_CANDIDATE_REGISTRY",
        }

    by_id = {h.candidate_id: h for h in hyps}
    reps = [by_id[c["representative_candidate_id"]] for c in canonical_registry["canonical_candidates"]]
    canon_by_rep = {c["representative_candidate_id"]: c for c in canonical_registry["canonical_candidates"]}
    by_obs: Dict[str, List[BehavioralHypothesisCandidate]] = {}
    for h in reps:
        by_obs.setdefault(h.observed_source_ref, []).append(h)

    structural_ok = False
    grounding_ok = False
    lexical_obj_ok = False
    c0_ok = False
    min_beh_ok = False
    downstream_ok = False
    full_path_ok = False
    combos_eval = 0
    total_bounded_combos = sum(
        sum(math.comb(len(v), r) for r in (1, 2, 3) if len(v) >= r)
        for v in by_obs.values()
    )
    witness: Optional[Dict[str, Any]] = None
    direct_witness: Optional[Dict[str, Any]] = None
    full_path_witness: Optional[Dict[str, Any]] = None
    full_path_unresolved_claims: List[str] = []
    last_c0_blocker = ""
    last_ds_blocker = ""
    val_ctx = _build_val_ctx(ticket, fus, "feas3g")

    for obs_id, obs_reps in by_obs.items():
        for r in (1, 2, 3):
            if len(obs_reps) < r:
                continue
            for comb in combinations(obs_reps, r):
                combos_eval += 1
                cids = [h.candidate_id for h in comb]
                mat = materialize_gsel_v2_candidates(
                    ticket_id=ticket["case_id"],
                    evidence_bundle_id=f"feas3g_{ticket['case_id']}",
                    title=ticket["title"],
                    detection_objective=ticket["description"],
                    logsource_category=ls_cat,
                    selected_candidate_ids=cids,
                    condition=" and ".join(cids),
                    gsel_bundle=gsel_bundle,
                )
                if mat["status"] != "MATERIALIZED" or not mat.get("spec_dict"):
                    continue
                spec_dict = mat["spec_dict"]
                c0 = verify_task03g_c0(ticket=ticket, spec_dict=spec_dict, gsel_bundle=gsel_bundle)
                if c0.get("branch_support"):
                    structural_ok = True
                    grounding_ok = True
                if c0.get("objective_compatibility_status") == "GROUNDED_LEXICAL_OVERLAP":
                    lexical_obj_ok = True
                if not c0.get("c0_accepted"):
                    if c0.get("c0_violations"):
                        last_c0_blocker = str(c0["c0_violations"][0].get("code") or "")
                    continue

                c0_ok = True
                fields_present = {h.field.lower() for h in comb}
                min_beh = ("image" in fields_present) and bool(fields_present & {"commandline", "targetobject", "targetfilename"})
                if min_beh:
                    min_beh_ok = True

                recon = reconcile_task03g_claims(
                    detection_objective=ticket["description"],
                    required_detection_claims=[f"{h.field} {h.operator} {h.value}" for h in comb],
                    contextual_notes=[],
                    alias_maps={},
                    gsel_bundle=gsel_bundle,
                    selection_conditions=spec_dict.get("selection_conditions") or [],
                    condition=spec_dict.get("condition") or "",
                    logsource_category=ls_cat,
                )
                recon_ok = recon["status"] == "CONSISTENT"

                canon_res = canonicalize_task03g_spec(ticket=ticket, spec_dict=spec_dict, gsel_bundle=gsel_bundle, validator_context=val_ctx)
                ds_status = canon_res["status"]
                pysig_status = "NOT_RUN"
                cand_ds_ok = False
                if canon_res.get("revalidated") and canon_res.get("canonical_spec_dict"):
                    spec_obj = DetectionSpecification.model_validate(canon_res["canonical_spec_dict"])
                    comp = DeterministicSigmaCompiler().compile(spec_obj, val_ctx)
                    ds_status = str(comp.status.value)
                    if comp.status == SigmaCompilationStatus.COMPILED and comp.yaml_rule:
                        ps = PySigmaAdapter().analyze_yaml(comp.yaml_rule)
                        pysig_status = "VALID" if len(ps.errors) == 0 else "INVALID"
                        if pysig_status == "VALID":
                            cand_ds_ok = True
                            downstream_ok = True
                        else:
                            last_ds_blocker = f"PYSIGMA_INVALID: {ps.errors[:1]}"
                    else:
                        last_ds_blocker = f"SIGMA_COMPILE_FAILED: {comp.status.value}"
                else:
                    vmsgs = canon_res.get("validator_messages") or []
                    last_ds_blocker = f"{canon_res['status']}: {vmsgs[0]}" if vmsgs else canon_res["status"]

                cand_witness = {
                    "witness_type": "DETERMINISTIC_FEASIBILITY_WITNESS_NOT_LLM",
                    "observation_witness": obs_id,
                    "candidate_ids": cids,
                    "canonical_candidate_ids": [canon_by_rep[cid]["canonical_candidate_id"] for cid in cids],
                    "predicates": [f"{h.field}:{h.operator}:{h.value}" for h in comb],
                    "reference_witnesses": [canon_by_rep[cid]["supporting_reference_ids"] for cid in cids],
                    "has_graph_support": any(canon_by_rep[cid]["has_graph_support"] for cid in cids),
                    "c0_result": c0,
                    "objective_reconciliation_status": recon["status"],
                    "objective_unresolved_claims": list(recon.get("unresolved_required_claims") or []),
                    "canonicalization_status": canon_res["status"],
                    "minimum_behavioral_structure_satisfied": min_beh,
                    "semantic_objective_sufficiency": "DETERMINISTIC_CLAIMS_CONSISTENT_NOT_SEMANTICALLY_VERIFIED" if recon_ok else "NOT_ESTABLISHED",
                    "downstream_compilation_status": ds_status,
                    "pysigma_status": pysig_status,
                }
                if witness is None or (cand_ds_ok and direct_witness is None):
                    witness = cand_witness
                if cand_ds_ok and direct_witness is None:
                    direct_witness = cand_witness
                    full_path_unresolved_claims = list(recon.get("unresolved_required_claims") or [])
                if cand_ds_ok and recon_ok:
                    full_path_ok = True
                    full_path_witness = cand_witness
                    witness = cand_witness
                    break
            if full_path_ok:
                break
        if full_path_ok:
            break

    if c0_ok:
        fclass = "FEASIBLE_FOR_SELECTION"
    elif not structural_ok:
        fclass = "STRUCTURALLY_INFEASIBLE"
    elif not grounding_ok:
        fclass = "GROUNDING_INFEASIBLE"
    elif not lexical_obj_ok:
        fclass = "OBJECTIVE_COMPATIBILITY_PENDING"
    else:
        fclass = "GROUNDING_INFEASIBLE"

    bounded_done = (combos_eval == total_bounded_combos)
    global_done = bounded_done and all(len(v) <= 3 for v in by_obs.values())
    if full_path_ok:
        term_reason = "FULL_PATH_WITNESS_FOUND_EARLY_STOP"
        final_blocker = None
    elif downstream_ok:
        term_reason = "EXHAUSTED_BOUNDED_SEARCH_DIRECT_WITNESS_ONLY"
        final_blocker = f"OBJECTIVE_CONSISTENCY_PENDING_REVIEW: {full_path_unresolved_claims}"
    elif c0_ok:
        term_reason = "EXHAUSTED_BOUNDED_SEARCH_C0_ONLY"
        final_blocker = last_ds_blocker or fclass
    else:
        term_reason = "EXHAUSTED_BOUNDED_SEARCH_UP_TO_SIZE_3"
        final_blocker = last_c0_blocker or fclass

    return {
        "feasibility_class": fclass,
        "structural_feasible": structural_ok,
        "grounding_feasible": grounding_ok,
        "lexical_objective_compatible": lexical_obj_ok,
        "objective_compatible": lexical_obj_ok,
        "complete_c0_feasible": c0_ok,
        "minimum_behavioral_structure_satisfied": min_beh_ok,
        "semantic_objective_sufficiency": "DETERMINISTIC_CLAIMS_CONSISTENT_NOT_SEMANTICALLY_VERIFIED" if full_path_ok else "NOT_ESTABLISHED",
        "downstream_compilation_eligible": downstream_ok,
        "full_path_eligible": full_path_ok,
        "search_strategy": "BOUNDED_PER_OBSERVATION_COMBINATIONS",
        "max_conjunction_size": 3,
        "combinations_evaluated": combos_eval,
        "total_bounded_combinations": total_bounded_combos,
        "witness_found": witness is not None,
        "termination_reason": term_reason,
        "bounded_search_complete": bounded_done,
        "global_search_complete": global_done,
        "witness": witness,
        "direct_witness": direct_witness,
        "full_path_witness": full_path_witness,
        "full_path_unresolved_claims": full_path_unresolved_claims,
        "blocker": final_blocker,
    }


def run_full_path_fixture_check(
    *,
    ticket: Dict[str, Any],
    fus: Dict[str, Any],
    gsel_bundle: GselV2GroundingBundle,
    alias_maps: Dict[str, Any],
    feasibility: Dict[str, Any],
    validate_and_resolve_fn: Any,
    attrs: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Priority B: Construct an explicitly labeled synthetic offline fixture from the witness and run evaluate_task03g_downstream."""
    w = feasibility.get("witness")
    if not w:
        return {
            "fixture_type": "SYNTHETIC_OFFLINE_FEASIBILITY_FIXTURE_NOT_LLM",
            "fixture_constructed": False,
            "full_path_status": "NO_WITNESS_AVAILABLE",
            "downstream_result": None,
        }
    id_to_alias = alias_maps.get("candidate_id_to_alias") or {}
    by_id = {h.candidate_id: h for h in gsel_bundle.behavioral_hypotheses}
    aliases: List[str] = []
    req_claims: List[str] = []
    for cid in w["candidate_ids"]:
        if cid in id_to_alias:
            aliases.append(id_to_alias[cid])
        else:
            h = by_id[cid]
            for rep_cid, al in id_to_alias.items():
                rh = by_id[rep_cid]
                if (rh.observed_source_ref, rh.field, rh.operator, rh.value.lower()) == (h.observed_source_ref, h.field, h.operator, h.value.lower()):
                    aliases.append(al)
                    break
        h = by_id[cid]
        req_claims.append(f"{h.field} {h.operator} {h.value}")

    if not aliases or len(aliases) != len(w["candidate_ids"]):
        return {
            "fixture_type": "SYNTHETIC_OFFLINE_FEASIBILITY_FIXTURE_NOT_LLM",
            "fixture_constructed": False,
            "full_path_status": "ALIAS_MAPPING_UNAVAILABLE",
            "downstream_result": None,
        }

    synthetic_decision = json.dumps({
        "incident_analysis_summary": f"SYNTHETIC_OFFLINE_FEASIBILITY_FIXTURE_NOT_LLM: {ticket.get('title', '')}",
        "detection_objective": ticket.get("description", ""),
        "required_detection_claims": req_claims,
        "contextual_notes": ["Synthetic offline feasibility fixture; not an actual LLM response."],
        "predicate_groups": [aliases],
        "reference_knowledge_utilization": "Synthetic offline witness verification.",
        "graph_evidence_used": False,
        "graph_evidence_aliases": [],
        "graph_evidence_utilization": "None",
        "rationale": "Synthetic offline feasibility fixture testing the shared 14-stage evaluator.",
        "limitations_or_abstention": "Synthetic offline test fixture only.",
        "abstain": False,
    })
    ds_res = evaluate_task03g_downstream(
        ticket=ticket,
        fus=fus,
        gsel_bundle=gsel_bundle,
        alias_maps=alias_maps,
        decision_content_str=synthetic_decision,
        validate_and_resolve_fn=validate_and_resolve_fn,
        attrs=attrs,
    )
    return {
        "fixture_type": "SYNTHETIC_OFFLINE_FEASIBILITY_FIXTURE_NOT_LLM",
        "fixture_constructed": True,
        "full_path_status": ds_res["overall_status"],
        "downstream_result": ds_res,
    }


def compute_cross_arm_graph_accounting(
    *,
    reg_m2a: Dict[str, Any],
    reg_m3: Dict[str, Any],
    reg_m2b: Dict[str, Any],
    witness_m3: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    """Gate 1E: Compute true cross-arm set differences for M3 vs M2_A and M3 vs M2_B."""
    def _sem_set(reg: Dict[str, Any]) -> Set[Tuple[str, str, str, str]]:
        return {
            (c["logsource_category"].lower(), c["field"].lower(), c["operator"].lower(), c["value"].lower())
            for c in reg["canonical_candidates"]
        }

    s_m2a = _sem_set(reg_m2a)
    s_m2b = _sem_set(reg_m2b)
    graph_cands = [c for c in reg_m3["canonical_candidates"] if c["has_graph_support"]]
    graph_sem = {
        (c["logsource_category"].lower(), c["field"].lower(), c["operator"].lower(), c["value"].lower())
        for c in graph_cands
    }
    return {
        "graph_supported_available_canonical": len(graph_cands),
        "graph_supported_unique_semantic_predicates": len(graph_sem),
        "graph_exclusive_vs_m2a": len(graph_sem - s_m2a),
        "graph_exclusive_vs_m2b": len(graph_sem - s_m2b),
        "graph_supported_feasibility_witness": bool(witness_m3 and witness_m3.get("has_graph_support")),
        "actual_selected_graph_predicates": "NOT_RUN",
        "materialized_graph_provenance": "NOT_RUN",
        "verified_graph_predicates": "NOT_RUN",
        "compiled_graph_predicates": "NOT_RUN",
    }
