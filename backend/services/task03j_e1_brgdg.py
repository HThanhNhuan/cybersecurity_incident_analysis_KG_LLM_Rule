"""Task 03J-E1 Execution & Verifier Integrity Closure Module (Isolated & Versioned).

Preserves all frozen historical Task 03G/03H/03I/03J-A/03J-C/03J-D/03J-E modules untouched.
Closes remaining P32-P37 correctness and verifier checks:
- P32: Reject missing observation provenance; require exact candidate_id/selection_id or
       independently verified (observation_id, field, operator, value) match.
- P33: Bind reference aliases (R01 -> canonical evidence_id) directly to canonical
       fus["reference_guidance"] records (never positional zipping across unrelated arrays);
       reject duplicated ranks in historical unambiguous rank mode.
- P34/P35: Enforce explicit non-empty abstention_or_partial_scope_reason when
           reduced_scope_explicit=True; keep exact-target vs parent-path partial coverage distinct.
- P36: Verify role, field, operator, value, observation_id, and telemetry semantics together.
- P37: Context-aware tokenization fixing hyphenated English false positives AND supporting
       single-character CLI switches (/d, /y, -f).
- Additional verifier checks: model requirement ID collisions, duplicate/conflicting
  requirement declarations, alternative-group branch membership, branch-local mandatory
  enforcement, unresolved objective consistency, and complete vs partial structural coverage.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Set, Tuple

from backend.detection_spec.gsel_v2 import GselV2GroundingBundle
from backend.detection_spec.task01_semantic_refinement import _typed_predicate_matches_token
from backend.detection_spec.typed_predicate_grounding_c0_v2 import _ast_to_dnf
from backend.rule_execution.predicate_evaluator import parse_condition
from backend.services.task03g_evaluator import verify_task03g_c0
from backend.services.task03i_c_methodology import build_task03i_c_selection_payload
from backend.services.task03j_a_brgdg import (
    BehavioralRequirementBundle,
    _token_boundary_in_text,
)
from backend.services.task03j_e_brgdg import (
    TASK03J_E_BRGDG_SYSTEM_PROMPT,
    _is_registry_parent_of,
    _role_field_compatible,
    assess_task03j_e_feasibility,
    build_brgdg_response_schema,
    extract_behavioral_requirements_v2,
    map_requirements_to_candidates_v2,
)

TASK03J_E1_VERSION = "task03j_e1_brgdg_v1"

# P37: Context-aware indicator tokenization supporting single-char CLI switches (/d, /y, -f)
# while never splitting hyphenated English words ("command-line") or "and/or".
_INDICATOR_TOKENS_V3_RE = re.compile(
    r"(?:(?<![A-Za-z0-9_])--?[A-Za-z0-9_]{1,}|(?<![A-Za-z0-9_./:-])/[A-Za-z0-9_]{1,}|[A-Za-z0-9_.-]+\.(?:exe|dll|hta|sct|vbs|ps1|js|bat)|\.[a-z]{2,10}\b)",
    re.IGNORECASE,
)


def build_task03j_e1_ollama_chat_payload(
    user_prompt: str,
    runtime_config: Dict[str, Any],
    schema_dict: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Task 03J-E1 Ollama /api/chat payload builder."""
    fmt_schema = schema_dict if schema_dict is not None else build_brgdg_response_schema()
    return {
        "model": runtime_config["model"],
        "messages": [
            {"role": "system", "content": TASK03J_E_BRGDG_SYSTEM_PROMPT},
            {"role": "user", "content": user_prompt},
        ],
        "stream": False,
        "format": fmt_schema,
        "options": {
            "temperature": runtime_config["temperature"],
            "num_gpu": runtime_config["num_gpu"],
            "num_ctx": runtime_config["num_ctx"],
            "num_predict": runtime_config["num_predict"],
        },
    }


def extract_indicator_tokens_v3(text: str) -> List[str]:
    """P37: Extract CLI flags (including single-char /d, /y, -f), executables, and extensions."""
    toks = _INDICATOR_TOKENS_V3_RE.findall(text or "")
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


def audit_objective_predicate_consistency_v3(
    *,
    detection_objective: str,
    selection_conditions: List[Dict[str, Any]],
    condition: str,
    structured_claims: Optional[Dict[str, List[str]]] = None,
) -> Dict[str, Any]:
    """P37 + Unresolved-objective guard: objective-predicate consistency."""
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
        toks = extract_indicator_tokens_v3(cl)
        if not toks:
            unresolved_required_claims.append(cl)
            unverified_claims.append(
                {
                    "claim": cl,
                    "role": "required_detection_claim",
                    "status": "UNVERIFIED_CLAIM",
                    "reason": "AMBIGUOUS_OR_NO_EXTRACTABLE_TOKENS",
                }
            )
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


def build_task03j_e1_selection_payload(
    *,
    ticket: Dict[str, Any],
    fus: Dict[str, Any],
    gsel_bundle: GselV2GroundingBundle,
    canonical_registry: Dict[str, Any],
    feasibility_summary: Dict[str, Any],
    req_bundle: BehavioralRequirementBundle,
    req_mapping: Dict[str, Any],
) -> Dict[str, Any]:
    """P33: Bind reference_alias (R01..Rxx) directly to canonical fus['reference_guidance'] records."""
    base = build_task03i_c_selection_payload(
        ticket=ticket,
        fus=fus,
        gsel_bundle=gsel_bundle,
        canonical_registry=canonical_registry,
        feasibility_summary=feasibility_summary,
    )
    payload = dict(base["payload"])
    alias_maps = dict(base["alias_maps"])

    # P33: Build reference_guidance directly from canonical fus["reference_guidance"] (no positional zipping)
    fus_refs = list(fus.get("reference_guidance") or [])
    ref_alias_to_id: Dict[str, str] = {}
    ref_id_to_alias: Dict[str, str] = {}
    rank_to_ids: Dict[str, List[str]] = {}
    annotated_refs: List[Dict[str, Any]] = []

    for idx, src_ref in enumerate(fus_refs, start=1):
        ev_id = str(src_ref.get("evidence_id") or "").strip()
        if not ev_id:
            raise RuntimeError(f"REFERENCE_GUIDANCE_MISSING_CANONICAL_ID at index {idx - 1}")
        ralias = f"R{idx:02d}"
        ref_alias_to_id[ralias] = ev_id
        ref_id_to_alias[ev_id] = ralias
        if src_ref.get("rank") is not None:
            rk = str(src_ref.get("rank"))
            rank_to_ids.setdefault(rk, []).append(ev_id)
        annotated_refs.append({
            "reference_alias": ralias,
            "evidence_id": ev_id,
            "rank": src_ref.get("rank"),
            "record_kind": src_ref.get("record_kind"),
            "retrieval_origin": src_ref.get("retrieval_origin"),
            "supporting_span": str(src_ref.get("canonical_text") or "")[:260],
        })

    # Unambiguous rank map ONLY when a rank maps to exactly 1 canonical evidence_id
    unambiguous_rank_to_id = {rk: eids[0] for rk, eids in rank_to_ids.items() if len(set(eids)) == 1}
    ambiguous_ranks = sorted(rk for rk, eids in rank_to_ids.items() if len(set(eids)) > 1)

    payload["reference_guidance"] = annotated_refs
    alias_maps["reference_alias_to_id"] = ref_alias_to_id
    alias_maps["reference_id_to_alias"] = ref_id_to_alias
    alias_maps["reference_rank_to_id"] = unambiguous_rank_to_id
    alias_maps["ambiguous_reference_ranks"] = ambiguous_ranks

    payload["methodology_version"] = TASK03J_E1_VERSION
    payload["extraction_completeness_status"] = req_bundle.extraction_completeness_status
    payload["deterministic_requirement_hints"] = [r.model_dump() for r in req_bundle.requirements]
    payload["alternative_requirement_groups"] = [g.model_dump() for g in req_bundle.alternative_groups]
    payload["unmatched_incident_clauses"] = list(req_bundle.unmatched_clauses)
    payload["requirement_to_candidate_support"] = [
        {
            "requirement_id": m["requirement_id"],
            "role": m["role"],
            "modality": m["modality"],
            "support_classification": m["support_classification"],
            "candidate_aliases": [mc["alias"] for mc in m["matched_candidates"]],
            "parent_path_only_candidates": [mc["alias"] for mc in m.get("parent_path_only_candidates") or []],
        }
        for m in req_mapping["mappings"]
    ]
    payload["response_contract_version"] = TASK03J_E1_VERSION
    payload["joint_analysis_instruction"] = (
        "In one structured response: (1) identify core behavioral requirements from the original incident objective "
        "with exact spans, observation refs, and reference_ids using reference_alias (R01, R02, ...) or canonical evidence_id, "
        "(2) map requirements strictly to authorized canonical aliases (or [] ONLY if listed in unsupported_or_unresolved_requirements), "
        "(3) select observation-local compatible predicate_groups, (4) declare global_required_claims, "
        "branch_local_required_claims ({alias, branch_index}), and alternative_claim_groups only when explicitly justified, "
        "and (5) explicitly declare unsupported_or_unresolved_requirements, reduced_scope_explicit=true, and a non-empty "
        "abstention_or_partial_scope_reason if narrower or parent-path only."
    )
    return {
        "payload": payload,
        "alias_maps": alias_maps,
        "constraint_closure": base["constraint_closure"],
    }


def _resolve_reference_id_v2(
    raw_ref: str,
    *,
    auth_ref_ids: Set[str],
    ref_alias_to_id: Dict[str, str],
    ref_rank_to_id: Dict[str, str],
    ambiguous_ranks: Set[str],
    allow_unambiguous_rank_refs: bool,
) -> Tuple[Optional[str], Optional[str]]:
    """P33: Resolve Rxx alias, canonical evidence_id, or unambiguous rank (offline legacy only)."""
    if raw_ref in auth_ref_ids:
        return raw_ref, None
    if raw_ref in ref_alias_to_id:
        target = ref_alias_to_id[raw_ref]
        if target in auth_ref_ids:
            return target, None
        return None, f"FOREIGN_REFERENCE_ALIAS_TARGET:{raw_ref}->{target}"
    if allow_unambiguous_rank_refs:
        if raw_ref in ambiguous_ranks:
            return None, f"AMBIGUOUS_HISTORICAL_RANK_REFERENCE:{raw_ref}"
        if raw_ref in ref_rank_to_id and ref_rank_to_id[raw_ref] in auth_ref_ids:
            return ref_rank_to_id[raw_ref], None
    return None, None


def _build_alias_to_selection_map_v2(
    *,
    selected_aliases: List[str],
    sel_conds: List[Dict[str, Any]],
    cand_by_id: Dict[str, Any],
    alias_to_cid: Dict[str, str],
) -> Tuple[Dict[str, str], List[str]]:
    """P32: Strict provenance-aware alias -> selection_id mapping (never accept missing provenance)."""
    alias_to_sel: Dict[str, str] = {}
    errors: List[str] = []

    for al in alias_to_cid:
        cid = alias_to_cid[al]
        h = cand_by_id.get(cid)
        if not h:
            continue
        h_obs = str(getattr(h, "observed_source_ref", "") or "").strip()
        h_fld = str(h.field or "")
        h_op = str(h.operator or "")
        h_val = str(h.value or "").lower()

        # 1. Exact candidate_id / selection_id match
        exact_cid = [
            str(sc.get("selection_id") or "")
            for sc in sel_conds
            if str(sc.get("candidate_id") or sc.get("selection_id") or "") == cid
        ]
        if len(exact_cid) == 1:
            alias_to_sel[al] = exact_cid[0]
            continue
        if len(exact_cid) > 1 and al in selected_aliases:
            errors.append(f"AMBIGUOUS_SELECTION_MAPPING:{al}:{exact_cid}")
            continue

        # 2. Require explicit non-empty observation provenance on BOTH hypothesis and selection_condition
        if not h_obs:
            if al in selected_aliases:
                errors.append(f"MISSING_HYPOTHESIS_OBSERVATION_PROVENANCE:{al}")
            continue

        matches: List[str] = []
        missing_sc_obs = False
        for sc in sel_conds:
            sc_sid = str(sc.get("selection_id") or "")
            if (
                str(sc.get("field") or "") == h_fld
                and str(sc.get("operator") or "") == h_op
                and str(sc.get("value") or "").lower() == h_val
            ):
                sc_obs = {str(x).strip() for x in (sc.get("source_observation_ids") or []) if str(x).strip()}
                if not sc_obs:
                    missing_sc_obs = True
                    continue
                if h_obs in sc_obs:
                    matches.append(sc_sid)

        if len(matches) == 1:
            alias_to_sel[al] = matches[0]
        elif len(matches) > 1 and al in selected_aliases:
            errors.append(f"AMBIGUOUS_SELECTION_MAPPING:{al}:{matches}")
        elif missing_sc_obs and al in selected_aliases:
            errors.append(f"MISSING_SELECTION_OBSERVATION_PROVENANCE:{al}")

    return alias_to_sel, errors


def verify_task03j_e1_behavioral_completeness(
    *,
    ticket: Dict[str, Any],
    gsel_bundle: GselV2GroundingBundle,
    alias_maps: Dict[str, Any],
    req_bundle: BehavioralRequirementBundle,
    req_mapping: Dict[str, Any],
    spec_dict: Optional[Dict[str, Any]],
    selected_aliases: List[str],
    declared_global_claims: List[str],
    declared_branch_local_claims: List[Any],
    declared_alternative_groups: List[Any],
    declared_unsupported_reqs: List[str],
    generated_objective: str,
    declared_requirement_coverage_claims: Optional[List[Any]] = None,
    cited_graph_aliases: Optional[List[str]] = None,
    identified_requirements: Optional[List[Any]] = None,
    requirement_to_candidate_mappings: Optional[List[Any]] = None,
    reduced_scope_explicit: bool = False,
    abstention_or_partial_scope_reason: str = "",
    observed_facts: Optional[List[Dict[str, Any]]] = None,
    reference_guidance: Optional[List[Dict[str, Any]]] = None,
    allow_unambiguous_rank_refs: bool = False,
) -> Dict[str, Any]:
    """Task 03J-E1 independent post-materialization, post-C0 behavioral completeness & scope verifier."""
    if not spec_dict:
        return {
            "verifier_version": TASK03J_E1_VERSION,
            "c0_accepted": False,
            "verified_structural_coverage": False,
            "verified_evidence_support": False,
            "original_incident_coverage": "INCOMPLETE",
            "generated_objective_consistency": "NOT_EVALUATED",
            "behavioral_status": "BEHAVIORAL_COVERAGE_PENDING_REVIEW",
            "semantic_acceptance_status": "SEMANTIC_ACCEPTANCE_PENDING_RESEARCHER",
            "satisfied_alternative_group_ids": [],
            "covered_requirement_ids": [],
            "parent_path_only_requirement_ids": [],
            "unresolved_model_requirement_ids": [],
            "resolved_reference_ids": [],
            "violations": ["NO_MATERIALIZED_SPEC"],
            "scope_diagnostics": ["NO_RULE_MATERIALIZED"],
        }

    # 1. Preserve independent C0 without weakening
    c0_res = verify_task03g_c0(ticket=ticket, spec_dict=spec_dict, gsel_bundle=gsel_bundle)
    if not c0_res.get("c0_accepted"):
        return {
            "verifier_version": TASK03J_E1_VERSION,
            "c0_accepted": False,
            "verified_structural_coverage": False,
            "verified_evidence_support": False,
            "original_incident_coverage": "INCOMPLETE",
            "generated_objective_consistency": "NOT_EVALUATED",
            "behavioral_status": "BEHAVIORAL_COVERAGE_PENDING_REVIEW",
            "semantic_acceptance_status": "SEMANTIC_ACCEPTANCE_PENDING_RESEARCHER",
            "satisfied_alternative_group_ids": [],
            "covered_requirement_ids": [],
            "parent_path_only_requirement_ids": [],
            "unresolved_model_requirement_ids": [],
            "resolved_reference_ids": [],
            "violations": [f"C0_REJECTED:{c0_res.get('c0_violations')}"],
            "scope_diagnostics": ["C0_GROUNDING_FAILED"],
        }

    # 2. Candidate & graph alias authorization
    auth_aliases = set((alias_maps.get("candidate_alias_to_id") or {}).keys())
    if not selected_aliases:
        return {
            "verifier_version": TASK03J_E1_VERSION,
            "c0_accepted": True,
            "verified_structural_coverage": False,
            "verified_evidence_support": False,
            "original_incident_coverage": "INCOMPLETE",
            "generated_objective_consistency": "NOT_EVALUATED",
            "behavioral_status": "BEHAVIORAL_COVERAGE_PENDING_REVIEW",
            "semantic_acceptance_status": "SEMANTIC_ACCEPTANCE_PENDING_RESEARCHER",
            "satisfied_alternative_group_ids": [],
            "covered_requirement_ids": [],
            "parent_path_only_requirement_ids": [],
            "unresolved_model_requirement_ids": [],
            "resolved_reference_ids": [],
            "violations": ["EMPTY_SELECTED_ALIASES"],
            "scope_diagnostics": ["NO_SELECTED_ALIASES"],
        }
    unauth = [a for a in selected_aliases if a not in auth_aliases]
    if unauth:
        return {
            "verifier_version": TASK03J_E1_VERSION,
            "c0_accepted": True,
            "verified_structural_coverage": False,
            "verified_evidence_support": False,
            "original_incident_coverage": "INCOMPLETE",
            "generated_objective_consistency": "NOT_EVALUATED",
            "behavioral_status": "BEHAVIORAL_COVERAGE_PENDING_REVIEW",
            "semantic_acceptance_status": "SEMANTIC_ACCEPTANCE_PENDING_RESEARCHER",
            "satisfied_alternative_group_ids": [],
            "covered_requirement_ids": [],
            "parent_path_only_requirement_ids": [],
            "unresolved_model_requirement_ids": [],
            "resolved_reference_ids": [],
            "violations": [f"UNAUTHORIZED_ALIASES:{unauth}"],
            "scope_diagnostics": ["UNAUTHORIZED_ALIAS_DETECTED"],
        }

    auth_graph = set((alias_maps.get("graph_alias_to_item") or {}).keys())
    unauth_graph = [g for g in (cited_graph_aliases or []) if g not in auth_graph]
    violations: List[str] = []
    scope_diags: List[str] = []
    if unauth_graph:
        violations.append(f"UNAUTHORIZED_GRAPH_ALIASES:{unauth_graph}")

    # 3. P32: Strict provenance-aware selection_id mapping
    sel_conds = list(spec_dict.get("selection_conditions") or [])
    cond_str = str(spec_dict.get("condition") or "")
    dnf_branches = _ast_to_dnf(parse_condition(cond_str)) if cond_str else []

    cand_by_id = {h.candidate_id: h for h in gsel_bundle.behavioral_hypotheses}
    alias_to_cid = dict(alias_maps.get("candidate_alias_to_id") or {})
    alias_to_sel, prov_errs = _build_alias_to_selection_map_v2(
        selected_aliases=selected_aliases,
        sel_conds=sel_conds,
        cand_by_id=cand_by_id,
        alias_to_cid=alias_to_cid,
    )
    violations.extend(prov_errs)

    if any(a not in alias_to_sel for a in selected_aliases):
        violations.append("EXTRANEOUS_OR_UNMATERIALIZED_SELECTED_ALIASES")
    selected_sels = {alias_to_sel[a] for a in selected_aliases if a in alias_to_sel}
    compiled_sels = {str(sc.get("selection_id") or "") for sc in sel_conds}
    if selected_sels != compiled_sels:
        violations.append("SELECTED_MATERIALIZED_PREDICATE_MISMATCH")

    # 3b. P33 + ID-collision checks for model-identified requirements
    ticket_text_low = f"{ticket.get('title') or ''} {ticket.get('description') or ''}".lower()
    obs_list = observed_facts if observed_facts is not None else gsel_bundle.observed_facts
    ref_list = reference_guidance if reference_guidance is not None else gsel_bundle.reference_guidance
    auth_obs_ids = {str(o.get("evidence_id") or "") for o in obs_list}
    auth_ref_ids = {str(r.get("evidence_id") or "") for r in ref_list if r.get("evidence_id")}
    ref_alias_to_id = dict(alias_maps.get("reference_alias_to_id") or {})
    ref_rank_to_id = dict(alias_maps.get("reference_rank_to_id") or {})
    ambiguous_ranks = set(alias_maps.get("ambiguous_reference_ranks") or [])

    if not ref_rank_to_id and ref_list:
        rk_to_eids: Dict[str, List[str]] = {}
        for r in ref_list:
            if r.get("rank") is not None and r.get("evidence_id"):
                rk_to_eids.setdefault(str(r.get("rank")), []).append(str(r.get("evidence_id")))
        ref_rank_to_id = {rk: eids[0] for rk, eids in rk_to_eids.items() if len(set(eids)) == 1}
        ambiguous_ranks |= {rk for rk, eids in rk_to_eids.items() if len(set(eids)) > 1}

    det_req_by_id = {r.requirement_id: r for r in req_bundle.requirements}
    model_req_by_id: Dict[str, Dict[str, Any]] = {}
    unresolved_model_req_ids: List[str] = []
    resolved_ref_ids_all: Set[str] = set()

    for ir in (identified_requirements or []):
        ird = ir.model_dump() if hasattr(ir, "model_dump") else dict(ir)
        rid = str(ird.get("requirement_id") or "")
        span = str(ird.get("source_span") or "").strip()
        obs_refs = [str(x) for x in (ird.get("observed_refs") or [])]
        ref_ids = [str(x) for x in (ird.get("reference_ids") or [])]

        if rid in model_req_by_id:
            violations.append(f"DUPLICATE_MODEL_REQUIREMENT_ID:{rid}")
            continue
        if rid in det_req_by_id:
            det_r = det_req_by_id[rid]
            if det_r.source_text_span.lower() != span.lower() or det_r.role != str(ird.get("role") or ""):
                violations.append(f"MODEL_REQUIREMENT_ID_COLLISION:{rid}")
                continue
        if not span or span.lower() not in ticket_text_low:
            violations.append(f"INVALID_MODEL_REQUIREMENT_SOURCE_SPAN:{rid}")
            continue
        if any(oid not in auth_obs_ids for oid in obs_refs):
            violations.append(f"INVALID_MODEL_OBSERVATION_ID:{rid}")
            continue

        bad_refs: List[str] = []
        for rfid in ref_ids:
            resolved_rf, err_msg = _resolve_reference_id_v2(
                rfid,
                auth_ref_ids=auth_ref_ids,
                ref_alias_to_id=ref_alias_to_id,
                ref_rank_to_id=ref_rank_to_id,
                ambiguous_ranks=ambiguous_ranks,
                allow_unambiguous_rank_refs=allow_unambiguous_rank_refs,
            )
            if not resolved_rf:
                bad_refs.append(err_msg or rfid)
            else:
                resolved_ref_ids_all.add(resolved_rf)
        if bad_refs:
            violations.append(f"INVALID_MODEL_REFERENCE_ID:{rid}:{bad_refs}")
            continue
        model_req_by_id[rid] = ird

    # Duplicate/conflicting unsupported declarations check
    seen_unsup: Set[str] = set()
    for urid in declared_unsupported_reqs:
        if urid in seen_unsup:
            violations.append(f"DUPLICATE_UNSUPPORTED_REQUIREMENT_ID:{urid}")
        seen_unsup.add(urid)
    unsup_set = set(str(x) for x in (declared_unsupported_reqs or []))

    # Model requirement-to-candidate mappings (P34 + P36 + duplicate check)
    model_mapped_allowed: Dict[str, Set[str]] = {}
    seen_mapping_rids: Set[str] = set()
    for mp_item in (requirement_to_candidate_mappings or []):
        mpd = mp_item.model_dump() if hasattr(mp_item, "model_dump") else dict(mp_item)
        rid = str(mpd.get("requirement_id") or "")
        c_als = [str(x) for x in (mpd.get("candidate_aliases") or [])]
        if rid in seen_mapping_rids:
            violations.append(f"DUPLICATE_MODEL_MAPPING_REQUIREMENT_ID:{rid}")
            continue
        seen_mapping_rids.add(rid)
        if rid not in model_req_by_id and rid not in det_req_by_id:
            violations.append(f"INVALID_MODEL_MAPPING_REQUIREMENT_ID:{rid}")
            continue
        if any(a not in auth_aliases for a in c_als):
            violations.append(f"UNAUTHORIZED_MODEL_MAPPING_ALIAS:{rid}:{c_als}")
            continue
        if not c_als and rid not in unsup_set:
            violations.append(f"EMPTY_MODEL_MAPPING_WITHOUT_UNSUPPORTED_DECLARATION:{rid}")
            continue
        if c_als and rid in unsup_set:
            violations.append(f"CONFLICTING_MAPPING_AND_UNSUPPORTED_REQUIREMENT:{rid}")
            continue
        if rid in model_req_by_id:
            ird = model_req_by_id[rid]
            span_low = str(ird.get("source_span") or "").lower().strip("\\")
            role = str(ird.get("role") or "")
            obs_set = set(str(x) for x in (ird.get("observed_refs") or []))
            verified_als: Set[str] = set()
            for al in c_als:
                h = cand_by_id.get(alias_to_cid.get(al, ""))
                if not h:
                    continue
                role_ok = _role_field_compatible(role, h.field, h.operator, req_bundle.logsource_category)
                tok_ok = _token_boundary_in_text(span_low, h.value.lower()) or h.value.lower().strip("\\") == span_low
                obs_ok = (not obs_set) or (str(h.observed_source_ref or "") in obs_set)
                if role_ok and tok_ok and obs_ok:
                    verified_als.add(al)
            model_mapped_allowed[rid] = verified_als
            if not verified_als:
                unresolved_model_req_ids.append(rid)
                scope_diags.append(f"MODEL_REQUIREMENT_UNRESOLVED:{rid}")

    # 4. Validate LLM-declared global_required_claims
    for ga in declared_global_claims:
        if ga not in selected_aliases or ga not in alias_to_sel:
            violations.append(f"INVALID_GLOBAL_CLAIM_ALIAS:{ga}")
        elif not dnf_branches or any(alias_to_sel[ga] not in br for br in dnf_branches):
            violations.append(f"DECLARED_GLOBAL_CLAIM_OMITTED_IN_BRANCH:{ga}")

    # 5. Validate LLM-declared branch_local_required_claims
    for bl in declared_branch_local_claims:
        bld = bl.model_dump() if hasattr(bl, "model_dump") else dict(bl)
        al = str(bld.get("alias") or "")
        bidx = bld.get("branch_index")
        if al not in selected_aliases or al not in alias_to_sel:
            violations.append(f"INVALID_BRANCH_LOCAL_CLAIM_ALIAS:{al}")
        elif not isinstance(bidx, int) or bidx < 0 or bidx >= len(dnf_branches):
            violations.append(f"INVALID_BRANCH_INDEX:{bidx}")
        elif alias_to_sel[al] not in dnf_branches[bidx]:
            violations.append(f"BRANCH_LOCAL_CLAIM_WRONG_BRANCH:{al}@branch_{bidx}")

    # 6. Validate LLM-declared alternative_claim_groups (including branch_indices membership!)
    for ag in declared_alternative_groups:
        agd = ag.model_dump() if hasattr(ag, "model_dump") else dict(ag)
        gid = agd.get("group_id")
        m_als = list(agd.get("member_aliases") or [])
        b_idxs = list(agd.get("branch_indices") or [])
        if len(m_als) < 2:
            violations.append(f"INVALID_ALTERNATIVE_GROUP_SIZE:{gid}")
            continue
        if any(a not in selected_aliases or a not in alias_to_sel for a in m_als):
            violations.append(f"UNGROUNDED_ALTERNATIVE_GROUP_ALIAS:{gid}")
            continue
        m_sels = {alias_to_sel[a] for a in m_als}
        if not any(set(br) & m_sels for br in dnf_branches):
            violations.append(f"ALTERNATIVE_GROUP_UNUSED_IN_DNF:{gid}")
            continue
        for bidx in b_idxs:
            if not isinstance(bidx, int) or bidx < 0 or bidx >= len(dnf_branches):
                violations.append(f"INVALID_ALTERNATIVE_GROUP_BRANCH_INDEX:{gid}:{bidx}")
            elif not (set(dnf_branches[bidx]) & m_sels):
                violations.append(f"ALTERNATIVE_GROUP_BRANCH_MISSING_MEMBER:{gid}@branch_{bidx}")

    # 7. P34: Validate ALL aliases in LLM-declared requirement_coverage_claims (+ duplicate check)
    valid_req_ids = set(det_req_by_id.keys()) | set(model_req_by_id.keys())
    map_by_rid = {m["requirement_id"]: m for m in req_mapping["mappings"]}
    seen_cov_rids: Set[str] = set()
    for rc in (declared_requirement_coverage_claims or []):
        rcd = rc.model_dump() if hasattr(rc, "model_dump") else dict(rc)
        rid = str(rcd.get("requirement_id") or "")
        c_als = list(rcd.get("candidate_aliases") or [])
        if rid in seen_cov_rids:
            violations.append(f"DUPLICATE_REQUIREMENT_COVERAGE_ID:{rid}")
            continue
        seen_cov_rids.add(rid)
        if rid not in valid_req_ids:
            violations.append(f"INVALID_REQUIREMENT_COVERAGE_ID:{rid}")
            continue
        if not c_als:
            if rid in unsup_set:
                scope_diags.append(f"EXPLICIT_UNSUPPORTED_REQUIREMENT_EMPTY_CLAIM:{rid}")
                continue
            violations.append(f"EMPTY_COVERAGE_CLAIM_WITHOUT_UNSUPPORTED_DECLARATION:{rid}")
            continue
        if rid in unsup_set:
            violations.append(f"CONFLICTING_SUPPORTED_AND_UNSUPPORTED_REQUIREMENT:{rid}")
            continue
        if any(a not in selected_aliases or a not in alias_to_sel for a in c_als):
            violations.append(f"INVALID_REQUIREMENT_COVERAGE_ALIASES:{rid}:{c_als}")
            continue
        allowed_for_req = (
            {mc["alias"] for mc in (map_by_rid.get(rid) or {}).get("matched_candidates") or []}
            | model_mapped_allowed.get(rid, set())
        )
        if not set(c_als).issubset(allowed_for_req):
            violations.append(f"REQUIREMENT_COVERAGE_SEMANTIC_MISMATCH:{rid}:{c_als}")

    for urid in declared_unsupported_reqs:
        if urid not in valid_req_ids:
            violations.append(f"INVALID_UNSUPPORTED_REQUIREMENT_ID:{urid}")

    # 8. P37 + Unresolved-objective guard: Generated objective consistency
    obj_audit = audit_objective_predicate_consistency_v3(
        detection_objective=generated_objective,
        selection_conditions=sel_conds,
        condition=cond_str,
        structured_claims=None,
    )
    gen_obj_consistent = bool(obj_audit.get("objective_logic_consistent"))
    if not gen_obj_consistent:
        if obj_audit.get("unresolved_required_claims"):
            violations.append("UNRESOLVED_GENERATED_OBJECTIVE_NO_EXTRACTABLE_TOKENS")
            scope_diags.append("OBJECTIVE_UNRESOLVED_NO_EXTRACTABLE_TOKENS")
        else:
            violations.append(
                f"OBJECTIVE_OVERCLAIM:{obj_audit.get('unsupported_required_claims') or obj_audit.get('partial_branch_claims')}"
            )
            scope_diags.append("OBJECTIVE_CLAIMS_UNSELECTED_OR_PARTIAL_FLAG")

    # 9. P34 + P35 + Branch-local mandatory enforcement
    covered_reqs: List[str] = []
    missing_mandatory_reqs: List[str] = []
    satisfied_alt_groups: List[str] = []
    parent_path_only_reqs: List[str] = []

    for req in req_bundle.requirements:
        mp = map_by_rid.get(req.requirement_id) or {}
        req_aliases = [mc["alias"] for mc in (mp.get("matched_candidates") or [])]
        req_sels = {alias_to_sel[a] for a in req_aliases if a in alias_to_sel}
        parent_aliases = [mc["alias"] for mc in (mp.get("parent_path_only_candidates") or [])]
        parent_sels = {alias_to_sel[a] for a in parent_aliases if a in alias_to_sel}

        if req.modality == "GLOBAL_REQUIRED":
            if req_sels and dnf_branches and all((set(br) & req_sels) for br in dnf_branches):
                covered_reqs.append(req.requirement_id)
            elif not req_sels and parent_sels and dnf_branches and all((set(br) & parent_sels) for br in dnf_branches):
                parent_path_only_reqs.append(req.requirement_id)
                if not reduced_scope_explicit:
                    missing_mandatory_reqs.append(req.requirement_id)
                    violations.append(f"REDUCED_SCOPE_NOT_EXPLICIT:{req.requirement_id}:{req.source_text_span}")
                else:
                    scope_diags.append(f"PARENT_PATH_REDUCED_SCOPE:{req.requirement_id}:{req.source_text_span}")
            elif not req_sels:
                missing_mandatory_reqs.append(req.requirement_id)
                violations.append(f"MISSING_GLOBAL_REQUIREMENT:{req.requirement_id}:{req.source_text_span}")
            else:
                missing_mandatory_reqs.append(req.requirement_id)
                violations.append(f"GLOBAL_REQUIREMENT_OMITTED_IN_BRANCH:{req.requirement_id}:{req.source_text_span}")
        elif req.modality == "BRANCH_LOCAL_REQUIRED":
            if not req_sels or not any(set(br) & req_sels for br in dnf_branches):
                missing_mandatory_reqs.append(req.requirement_id)
                violations.append(f"BRANCH_LOCAL_REQUIREMENT_UNSATISFIED:{req.requirement_id}:{req.source_text_span}")
            else:
                covered_reqs.append(req.requirement_id)
        elif req.modality == "ALTERNATIVE_GROUP_MEMBER":
            if req_sels and any(set(br) & req_sels for br in dnf_branches):
                covered_reqs.append(req.requirement_id)
        elif req.modality == "UNRESOLVED":
            scope_diags.append(f"UNRESOLVED_REQUIREMENT_PRESENT:{req.requirement_id}:{req.source_text_span}")

    for grp in req_bundle.alternative_groups:
        grp_sels: Set[str] = set()
        for rid in grp.member_requirement_ids:
            mp = map_by_rid.get(rid) or {}
            for mc in (mp.get("matched_candidates") or []):
                if mc["alias"] in alias_to_sel:
                    grp_sels.add(alias_to_sel[mc["alias"]])
        if not grp_sels or any(not (set(br) & grp_sels) for br in dnf_branches):
            violations.append(f"ALTERNATIVE_GROUP_UNSATISFIED:{grp.group_id}")
        else:
            satisfied_alt_groups.append(grp.group_id)

    for ir_id, ird in model_req_by_id.items():
        mod = str(ird.get("modality") or "")
        m_als = model_mapped_allowed.get(ir_id, set())
        m_sels = {alias_to_sel[a] for a in m_als if a in alias_to_sel}
        if mod == "GLOBAL_REQUIRED":
            if not m_sels or not dnf_branches or any(not (set(br) & m_sels) for br in dnf_branches):
                missing_mandatory_reqs.append(ir_id)
                violations.append(f"MISSING_MODEL_GLOBAL_REQUIREMENT:{ir_id}")
        elif mod == "BRANCH_LOCAL_REQUIRED":
            if not m_sels or not dnf_branches or not any(set(br) & m_sels for br in dnf_branches):
                missing_mandatory_reqs.append(ir_id)
                violations.append(f"BRANCH_LOCAL_MODEL_REQUIREMENT_UNSATISFIED:{ir_id}")

    # P34/P35: Explicit partial-scope reason enforcement
    if reduced_scope_explicit and not str(abstention_or_partial_scope_reason or "").strip():
        violations.append("MISSING_PARTIAL_SCOPE_REASON")

    has_unresolved = (
        bool(req_bundle.unmatched_clauses)
        or any(r.modality == "UNRESOLVED" for r in req_bundle.requirements)
        or bool(declared_unsupported_reqs)
        or bool(unresolved_model_req_ids)
        or bool(parent_path_only_reqs)
        or reduced_scope_explicit
    )
    if has_unresolved and not reduced_scope_explicit:
        scope_diags.append("REDUCED_SCOPE_NOT_EXPLICIT_WITH_UNRESOLVED_CLAUSES")

    if not missing_mandatory_reqs and not has_unresolved and not violations:
        orig_cov = "EXTRACTED_HINTS_STRUCTURALLY_COVERED"
    elif covered_reqs or satisfied_alt_groups or parent_path_only_reqs:
        orig_cov = "PARTIAL_REDUCED_SCOPE"
    else:
        orig_cov = "INCOMPLETE"

    verified_struct = len(violations) == 0
    verified_ev = (
        verified_struct
        and all(
            not r.observed_evidence_refs or r.requirement_id in covered_reqs
            for r in req_bundle.requirements
            if r.modality == "GLOBAL_REQUIRED"
        )
    )

    if not verified_struct:
        beh_status = "BEHAVIORAL_COVERAGE_PENDING_REVIEW"
    elif orig_cov == "EXTRACTED_HINTS_STRUCTURALLY_COVERED":
        beh_status = "BEHAVIORAL_COVERAGE_VERIFIED_COMPLETE"
    else:
        beh_status = "BEHAVIORAL_COVERAGE_VERIFIED_REDUCED_SCOPE"

    return {
        "verifier_version": TASK03J_E1_VERSION,
        "c0_accepted": True,
        "verified_structural_coverage": verified_struct,
        "verified_evidence_support": verified_ev,
        "original_incident_coverage": orig_cov,
        "generated_objective_consistency": "CONSISTENT" if gen_obj_consistent else "UNRESOLVED_OR_OVERCLAIM_DETECTED",
        "behavioral_status": beh_status,
        "semantic_acceptance_status": "SEMANTIC_ACCEPTANCE_PENDING_RESEARCHER",
        "satisfied_alternative_group_ids": sorted(set(satisfied_alt_groups)),
        "covered_requirement_ids": sorted(set(covered_reqs)),
        "parent_path_only_requirement_ids": sorted(set(parent_path_only_reqs)),
        "unresolved_model_requirement_ids": sorted(set(unresolved_model_req_ids)),
        "resolved_reference_ids": sorted(resolved_ref_ids_all),
        "violations": violations,
        "scope_diagnostics": sorted(set(scope_diags)),
    }
