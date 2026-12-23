"""Task 01 Isolated Semantic Refinement Module (Experimental, Opt-In Only).

Preserves V3 baselines, C0 R1, GSEL V1, APP-4.4D, APP-4.4C-SUP, and production defaults untouched.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Dict, List, Optional, Set, Tuple

from backend.detection_spec.detection_spec_models import DetectionSpecification, ValidationStatus
from backend.detection_spec.detection_spec_validator import DetectionSpecValidator
from backend.detection_spec.typed_predicate_grounding_c0_v2 import _ast_to_dnf, verify_gsel_v2_spec_with_c0_v2
from backend.rule_execution.predicate_evaluator import parse_condition

TASK01_VERSION = "task01_semantic_refinement_v2"

CASE_INSENSITIVE_WINDOWS_FIELDS = {
    "image", "commandline", "parentimage", "parentcommandline",
    "targetobject", "targetfilename", "queryname",
}
CASE_INSENSITIVE_OPERATORS = {"equals", "contains", "endswith", "startswith"}


def _extract_indicator_tokens(text: str) -> List[str]:
    """Extract explicit CLI flags, executables/extensions, or TLD/domain indicators."""
    toks = re.findall(
        r"(?:--?[A-Za-z0-9_]{2,}|/[A-Za-z0-9_]{2,}|[A-Za-z0-9_.-]+\.(?:exe|dll|hta|sct|vbs|ps1|js|bat)|\.[a-z]{2,10}\b)",
        text or "",
        flags=re.IGNORECASE,
    )
    out: List[str] = []
    seen_low: Set[str] = set()
    for t in toks:
        tl = t.lower().strip()
        if tl in (".e", ".g", ".e.g"):
            continue
        if tl not in seen_low:
            seen_low.add(tl)
            out.append(t.strip())
    return out


def _typed_predicate_matches_token(tok: str, sel: Dict[str, Any]) -> bool:
    """Conservative typed predicate compatibility (not unrestricted substring overlap)."""
    tl = tok.lower().strip()
    fld = str(sel.get("field") or "").lower().strip()
    op = str(sel.get("operator") or "").lower().strip()
    val = str(sel.get("value") or "").lower().strip()
    if not val or op not in CASE_INSENSITIVE_OPERATORS:
        return False

    # CLI flags (/Create, -decode) must match CommandLine/ParentCommandLine at flag boundary
    if tl.startswith("/") or tl.startswith("-"):
        if fld not in ("commandline", "parentcommandline"):
            return False
        return bool(re.search(rf"(?:^|\s){re.escape(tl)}(?:\s|$)", val)) or val == tl

    # Executables/scripts must match Image/ParentImage/TargetFilename basename or CommandLine token
    if re.search(r"\.(?:exe|dll|hta|sct|vbs|ps1|js|bat)$", tl):
        if fld in ("image", "parentimage", "targetfilename"):
            base = val.replace("/", "\\").split("\\")[-1]
            return base == tl or val.endswith("\\" + tl)
        if fld in ("commandline", "parentcommandline"):
            return bool(re.search(rf"(?:^|[\s\\\"]){re.escape(tl)}(?:$|[\s\\\"])", val))
        return False

    # TLD/domain suffix must match QueryName/DestinationHostname/CommandLine
    if tl.startswith("."):
        if fld in ("queryname", "destinationhostname", "commandline"):
            return val.endswith(tl) or bool(re.search(rf"{re.escape(tl)}(?:$|[\s/])", val))
        return False

    return False


def audit_objective_predicate_consistency(
    *,
    detection_objective: str,
    selection_conditions: List[Dict[str, Any]],
    condition: str,
    structured_claims: Optional[Dict[str, List[str]]] = None,
) -> Dict[str, Any]:
    """Check objective-predicate consistency against DNF branch semantics without rewriting or downgrading."""
    sel_by_id = {str(s["selection_id"]): s for s in (selection_conditions or [])}
    dnf_branches: List[Tuple[str, ...]] = []
    if condition and sel_by_id:
        try:
            ast = parse_condition(condition)
            dnf_branches = _ast_to_dnf(ast)
        except Exception:
            dnf_branches = []

    required_claims: List[str] = []
    contextual_notes: List[str] = []
    if structured_claims is not None:
        required_claims = [str(c).strip() for c in (structured_claims.get("required_detection_claims") or []) if str(c).strip()]
        contextual_notes = [str(c).strip() for c in (structured_claims.get("contextual_notes") or []) if str(c).strip()]
    else:
        # Never silently downgrade free-text objective clauses into contextual_notes
        if str(detection_objective or "").strip():
            required_claims = [str(detection_objective).strip()]

    def _claim_in_branch(tok: str, branch: Tuple[str, ...]) -> bool:
        return any(_typed_predicate_matches_token(tok, sel_by_id[sid]) for sid in branch if sid in sel_by_id)

    claim_results: List[Dict[str, Any]] = []
    unsupported_required: List[str] = []
    partial_branch_claims: List[str] = []
    unresolved_required_claims: List[str] = []
    unverified_claims: List[Dict[str, Any]] = []

    for cl in required_claims:
        toks = _extract_indicator_tokens(cl)
        if not toks:
            unresolved_required_claims.append(cl)
            unverified_claims.append({"claim": cl, "role": "required_detection_claim", "status": "UNVERIFIED_CLAIM", "reason": "AMBIGUOUS_OR_NO_EXTRACTABLE_TOKENS"})
            continue
        for tok in toks:
            if not dnf_branches:
                unsupported_required.append(tok)
                claim_results.append({"token": tok, "claim": cl, "status": "UNSUPPORTED_REQUIRED_CLAIM", "branch_coverage": "0/0"})
                continue
            hits = sum(1 for br in dnf_branches if _claim_in_branch(tok, br))
            if hits == len(dnf_branches):
                claim_results.append({"token": tok, "claim": cl, "status": "SUPPORTED_ALL_BRANCHES", "branch_coverage": f"{hits}/{len(dnf_branches)}"})
            elif hits > 0:
                partial_branch_claims.append(tok)
                claim_results.append({"token": tok, "claim": cl, "status": "PARTIAL_BRANCH_COVERAGE_ONLY", "branch_coverage": f"{hits}/{len(dnf_branches)}"})
            else:
                unsupported_required.append(tok)
                claim_results.append({"token": tok, "claim": cl, "status": "UNSUPPORTED_REQUIRED_CLAIM", "branch_coverage": f"0/{len(dnf_branches)}"})

    for note in contextual_notes:
        unverified_claims.append({"claim": note, "role": "contextual_note", "status": "UNVERIFIED_CLAIM"})

    consistent = (
        bool(dnf_branches)
        and bool(claim_results)
        and len(unsupported_required) == 0
        and len(partial_branch_claims) == 0
        and len(unresolved_required_claims) == 0
    )
    return {
        "required_detection_claims": required_claims,
        "contextual_notes": contextual_notes,
        "unverified_claims": unverified_claims,
        "unresolved_required_claims": unresolved_required_claims,
        "claim_results": claim_results,
        "unsupported_required_claims": sorted(set(unsupported_required)),
        "partial_branch_claims": sorted(set(partial_branch_claims)),
        "objective_logic_consistent": consistent,
        "status": "CONSISTENT" if consistent else "PENDING_REVIEW",
        "blocks_compilation": not consistent,
    }


def _canonical_predicate_key(sel: Dict[str, Any], *, platform: str, logsource_category: str) -> Optional[Tuple[str, str, str, str]]:
    """Operator- and explicit-platform-aware canonical predicate key; never assumes Windows when missing."""
    op = str(sel.get("operator") or "").lower().strip()
    fld = str(sel.get("field") or "").strip()
    val = sel.get("value")
    plat = str(platform or "").lower().strip()
    if not plat or op not in CASE_INSENSITIVE_OPERATORS or not isinstance(val, str):
        return None
    if plat == "windows" and fld.lower() in CASE_INSENSITIVE_WINDOWS_FIELDS:
        return (logsource_category.lower().strip(), fld.lower(), op, val.lower())
    # Case-sensitive exact preservation for non-Windows platforms
    return (logsource_category.lower().strip(), fld, op, val)


def canonicalize_verified_dnf_spec(
    *,
    ticket: Dict[str, Any],
    spec_dict: Dict[str, Any],
    gsel_bundle: Any,
    validator_context: Any,
) -> Dict[str, Any]:
    """Deterministically canonicalize predicates and DNF branches ONLY after C0 V2 succeeds."""
    c0_orig = verify_gsel_v2_spec_with_c0_v2(ticket=ticket, spec_dict=spec_dict, gsel_bundle=gsel_bundle)
    if not c0_orig["c0_accepted"]:
        return {
            "status": "SKIPPED_ORIGINAL_C0_REJECTED",
            "c0_original": c0_orig,
            "canonical_spec_dict": None,
            "equivalence_verified": False,
            "revalidated": False,
        }

    ls_cat = str((spec_dict.get("log_source") or {}).get("category") or "")
    platform = str(ticket.get("platform") or "").strip()
    sel_by_id = {str(s["selection_id"]): s for s in (spec_dict.get("selection_conditions") or [])}
    dnf_branches = _ast_to_dnf(parse_condition(str(spec_dict.get("condition") or "")))

    canon_preds: Dict[Tuple[str, str, str, str], Dict[str, Any]] = {}
    orig_sid_to_canon_sid: Dict[str, str] = {}
    pred_prov_map: Dict[str, Dict[str, Any]] = {}

    for sid, sel in sel_by_id.items():
        ckey = _canonical_predicate_key(sel, platform=platform, logsource_category=ls_cat)
        if ckey is None:
            return {
                "status": "UNCHANGED_UNSUPPORTED_EQUIVALENCE",
                "c0_original": c0_orig,
                "canonical_spec_dict": None,
                "equivalence_verified": False,
                "revalidated": False,
            }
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
        else:
            csid = canon_preds[ckey]["selection_id"]
            # Preserve exact field casing if different field mappings existed before merging
            if canon_preds[ckey]["field"] != sel["field"] and plat_is_sensitive(platform):
                return {
                    "status": "UNCHANGED_DISTINCT_FIELD_MAPPING",
                    "c0_original": c0_orig,
                    "canonical_spec_dict": None,
                    "equivalence_verified": False,
                    "revalidated": False,
                }
            canon_preds[ckey]["evidence_ids"] = sorted(set(canon_preds[ckey]["evidence_ids"]) | set(sel.get("evidence_ids") or []))
            pred_prov_map[csid]["original_selection_ids"].append(sid)
            pred_prov_map[csid]["original_evidence_ids"] = sorted(set(pred_prov_map[csid]["original_evidence_ids"]) | set(sel.get("evidence_ids") or []))
        orig_sid_to_canon_sid[sid] = csid

    # Canonicalize DNF branches, preserving original branch witnesses
    orig_witness_by_idx = {bt["branch_index"]: bt for bt in (c0_orig.get("branch_traces") or [])}
    canon_branches: List[Tuple[str, ...]] = []
    branch_prov_map: List[Dict[str, Any]] = []
    seen_branch_sets: Dict[Tuple[str, ...], int] = {}

    for b_idx, br in enumerate(dnf_branches):
        c_set = tuple(sorted({orig_sid_to_canon_sid[sid] for sid in br}))
        witness = {
            "original_branch_index": b_idx,
            "original_selections": list(br),
            "observed_ref": orig_witness_by_idx.get(b_idx, {}).get("observed_ref"),
        }
        if c_set not in seen_branch_sets:
            seen_branch_sets[c_set] = len(canon_branches)
            canon_branches.append(c_set)
            branch_prov_map.append({
                "canonical_branch_index": len(canon_branches) - 1,
                "canonical_selections": list(c_set),
                "original_branch_witnesses": [witness],
            })
        else:
            idx = seen_branch_sets[c_set]
            branch_prov_map[idx]["original_branch_witnesses"].append(witness)

    group_exprs = [
        " and ".join(cb) if len(cb) == 1 else (f"({' and '.join(cb)})" if len(canon_branches) > 1 else " and ".join(cb))
        for cb in canon_branches
    ]
    canon_cond = " or ".join(group_exprs)
    canon_sels = list(canon_preds.values())

    # Structural DNF set equality + reparsed AST DNF equality (works for any predicate count, including >10)
    orig_dnf_sets = {frozenset(orig_sid_to_canon_sid[sid] for sid in br) for br in dnf_branches}
    new_dnf_sets = {frozenset(cb) for cb in canon_branches}
    try:
        reparsed_dnf = _ast_to_dnf(parse_condition(canon_cond))
        reparsed_sets = {frozenset(br) for br in reparsed_dnf}
        structural_equiv_ok = (orig_dnf_sets == new_dnf_sets) and (reparsed_sets == new_dnf_sets)
    except Exception:
        structural_equiv_ok = False

    # Optional truth-table double-check when <= 10 canonical predicates
    truth_table_ok = True
    canon_sids = [s["selection_id"] for s in canon_sels]
    if structural_equiv_ok and len(canon_sids) <= 10:
        for mask in range(1 << len(canon_sids)):
            true_set = {canon_sids[i] for i in range(len(canon_sids)) if (mask >> i) & 1}
            if any(br.issubset(true_set) for br in orig_dnf_sets) != any(br.issubset(true_set) for br in new_dnf_sets):
                truth_table_ok = False
                break

    equiv_ok = structural_equiv_ok and truth_table_ok
    if not equiv_ok:
        return {
            "status": "EQUIVALENCE_VERIFICATION_FAILED",
            "c0_original": c0_orig,
            "canonical_spec_dict": None,
            "equivalence_verified": False,
            "revalidated": False,
        }

    canon_spec = json.loads(json.dumps(spec_dict))
    canon_spec["selection_conditions"] = canon_sels
    canon_spec["condition"] = canon_cond
    canon_spec["evidence_ids"] = sorted({eid for s in canon_sels for eid in s["evidence_ids"]})
    canon_spec["required_fields"] = sorted({s["field"] for s in canon_sels})

    spec_obj = DetectionSpecification.model_validate(canon_spec)
    val_status, val_msgs, val_conf, _ = DetectionSpecValidator().validate_detailed(spec_obj, validator_context)
    canon_spec["validation_status"] = val_status.value
    canon_spec["validated_confidence"] = val_conf

    revalidated = val_status == ValidationStatus.VERIFIED
    return {
        "status": "CANONICALIZED_AND_REVALIDATED" if revalidated else "REVALIDATION_FAILED",
        "c0_original": c0_orig,
        "original_predicate_count": len(sel_by_id),
        "canonical_predicate_count": len(canon_sels),
        "original_branch_count": len(dnf_branches),
        "canonical_branch_count": len(canon_branches),
        "equivalence_verified": equiv_ok,
        "revalidated": revalidated,
        "validator_status": val_status.value,
        "validator_messages": val_msgs,
        "predicate_provenance_map": pred_prov_map,
        "branch_provenance_map": branch_prov_map,
        "canonical_spec_dict": canon_spec if revalidated else None,
    }


def plat_is_sensitive(platform: str) -> bool:
    return str(platform or "").lower().strip() != "windows"


def audit_narrative_claims(
    *,
    llm_decision: Dict[str, Any],
    observed_records: List[Dict[str, Any]],
    reference_records: List[Dict[str, Any]],
    contradictory_evidence: Optional[List[Dict[str, Any]]] = None,
    verified_claims: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Conservative factual claim auditor: token presence is screening only; free-text stays UNVERIFIED_CLAIM."""
    obs_blob = json.dumps(observed_records, ensure_ascii=False).lower()
    ref_blob = " ".join(str(r.get("canonical_text") or r.get("supporting_span") or "") for r in reference_records).lower()
    evidence_blob = obs_blob + " " + ref_blob

    contra_by_field = {str(c.get("field") or ""): c for c in (contradictory_evidence or []) if c.get("source_provenance") and c.get("contradiction_reason")}
    verified_by_field = {str(v.get("field") or ""): v for v in (verified_claims or []) if v.get("verification_mechanism") and v.get("source_provenance")}

    narratives = [
        ("incident_analysis_summary", str(llm_decision.get("incident_analysis_summary") or "")),
        ("detection_objective", str(llm_decision.get("detection_objective") or "")),
        ("rationale", str(llm_decision.get("rationale") or "")),
    ]

    audited_items: List[Dict[str, Any]] = []
    for field_name, text in narratives:
        if not text.strip():
            continue
        screened_tokens = _extract_indicator_tokens(text)
        missing_tokens = [t for t in screened_tokens if t.lower().lstrip("\\/") not in evidence_blob]
        present_tokens = [t for t in screened_tokens if t.lower().lstrip("\\/") in evidence_blob]
        screening_status = "MISSING_TOKENS" if missing_tokens else ("TOKENS_IN_EVIDENCE" if present_tokens else "NO_TECHNICAL_TOKENS")

        if field_name in contra_by_field:
            c_rec = contra_by_field[field_name]
            audited_items.append({
                "field": field_name,
                "status": "CONTRADICTED_BY_EVIDENCE",
                "token_screening_status": screening_status,
                "present_tokens_screened": present_tokens,
                "missing_tokens": missing_tokens,
                "source_provenance": c_rec["source_provenance"],
                "reason": c_rec["contradiction_reason"],
            })
        elif field_name in verified_by_field:
            v_rec = verified_by_field[field_name]
            audited_items.append({
                "field": field_name,
                "status": "SUPPORTED_BY_EVIDENCE",
                "token_screening_status": screening_status,
                "present_tokens_screened": present_tokens,
                "missing_tokens": missing_tokens,
                "source_provenance": v_rec["source_provenance"],
                "reason": f"Verified via {v_rec['verification_mechanism']}.",
            })
        else:
            audited_items.append({
                "field": field_name,
                "status": "UNVERIFIED_CLAIM",
                "token_screening_status": screening_status,
                "present_tokens_screened": present_tokens,
                "missing_tokens": missing_tokens,
                "reason": (
                    f"Technical token(s) absent from evidence: {missing_tokens}"
                    if missing_tokens
                    else "Free-text assertion remains UNVERIFIED_CLAIM (token presence is screening only)."
                ),
            })

    return {
        "task01_version": TASK01_VERSION,
        "abstain": bool(llm_decision.get("abstain")),
        "audited_narratives": audited_items,
        "has_unverified_or_contradicted": any(x["status"] in ("UNVERIFIED_CLAIM", "CONTRADICTED_BY_EVIDENCE") for x in audited_items),
        "contradicted_count": sum(1 for x in audited_items if x["status"] == "CONTRADICTED_BY_EVIDENCE"),
        "unverified_count": sum(1 for x in audited_items if x["status"] == "UNVERIFIED_CLAIM"),
    }


def build_verification_scope_report(
    *,
    c0_res: Optional[Dict[str, Any]],
    obj_audit: Optional[Dict[str, Any]],
    narr_audit: Dict[str, Any],
    canon_res: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    return {
        "atomic_grounding_verification": (c0_res or {}).get("atomic_support", False),
        "branch_consistency_verification": (c0_res or {}).get("branch_support", False),
        "objective_logic_consistency": (obj_audit or {}).get("status", "NOT_RUN"),
        "narrative_claim_verification_status": "CONTAINS_UNVERIFIED_OR_CONTRADICTED" if narr_audit["has_unverified_or_contradicted"] else "EXPLICITLY_VERIFIED",
        "canonicalization_and_equivalence_status": (canon_res or {}).get("status", "NOT_RUN"),
        "unresolved_semantic_limitations": [
            "Benign-vs-malicious discrimination for dual-use tools cannot be proven by lexical or syntactic checks.",
            "Free-text narrative causality and intent remain UNVERIFIED_CLAIM outside explicit claim-level verification.",
        ],
    }
