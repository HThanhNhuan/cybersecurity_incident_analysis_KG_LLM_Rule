"""Task 04A Controlled Deterministic No-LLM Baseline Selector (Additive & Isolated).

Implements an a priori, generalizable deterministic selection policy using ONLY
authorized generation inputs (canonical_registry, alias_maps, deterministic
behavioral requirements, requirement-to-candidate mappings, constraint closure,
and feasibility assessment).

Zero LLM calls. Zero access to LLM responses, ground truth, or replay outcomes.
Zero case-ID-specific exceptions. Preserves C0 and E2 behavioral verification.
"""

from __future__ import annotations

import itertools
import time
from typing import Any, Dict, List, Optional, Set, Tuple

from backend.detection_spec.gsel_v2 import GselV2GroundingBundle, materialize_gsel_v2_candidates
from backend.services.task03g_evaluator import verify_task03g_c0
from backend.services.task03j_a_brgdg import (
    BehavioralRequirementBundle,
    BrgdgSelectionDecision,
)
from backend.services.task03j_e2_brgdg import canonicalize_windows_span

TASK04A_VERSION = "task04a_deterministic_v1"

_SUPPORT_STRENGTH_RANK: Dict[str, int] = {
    "LITERAL_REFERENCE_SUPPORT": 0,
    "SEMANTIC_REFERENCE_SUPPORT": 1,
    "LEXICAL_REFERENCE_MENTION_ONLY": 2,
    "UNVERIFIED_BEHAVIORAL_HYPOTHESIS": 3,
}

MAX_BRANCH_COMBINATIONS_PER_OBS = 32
MAX_TOTAL_DNF_BRANCHES = 12


def _cand_rank_key(alias: str, cand_by_id: Dict[str, Any], alias_to_cid: Dict[str, str]) -> Tuple[int, str]:
    cid = alias_to_cid.get(alias, "")
    h = cand_by_id.get(cid)
    st = str(getattr(h, "support_strength", "") or "UNVERIFIED_BEHAVIORAL_HYPOTHESIS")
    return (_SUPPORT_STRENGTH_RANK.get(st, 9), alias)


def _extract_objective_token_for_cand(h: Any) -> str:
    """Derive a clean telemetry token from a selected candidate for deterministic objective synthesis."""
    fld = str(h.field or "").lower().strip()
    val = canonicalize_windows_span(str(h.value or "").strip())
    if fld in ("image", "parentimage"):
        return val.replace("/", "\\").split("\\")[-1]
    if fld == "destinationport":
        return f"port {val}"
    return val


def _synthesize_deterministic_objective(
    *,
    logsource_category: str,
    branch_aliases_list: List[List[str]],
    cand_by_id: Dict[str, Any],
    alias_to_cid: Dict[str, str],
) -> str:
    """Synthesize a Boolean-accurate detection_objective purely from selected predicates."""
    if not branch_aliases_list:
        return ""

    # Common normalized (field, token) across ALL branches -> global tokens
    branch_tok_pairs: List[List[Tuple[str, str]]] = []
    for b in branch_aliases_list:
        pairs: List[Tuple[str, str]] = []
        for al in b:
            h = cand_by_id.get(alias_to_cid.get(al, ""))
            if h:
                tok = _extract_objective_token_for_cand(h)
                if tok:
                    pairs.append((str(h.field or "").lower().strip(), tok))
        branch_tok_pairs.append(pairs)

    common_keys = set.intersection(*[{(f, t.lower()) for f, t in ps} for ps in branch_tok_pairs]) if branch_tok_pairs else set()
    global_toks: List[str] = []
    seen_g: Set[str] = set()
    for f, tok in (branch_tok_pairs[0] if branch_tok_pairs else []):
        if (f, tok.lower()) in common_keys and tok.lower() not in seen_g:
            seen_g.add(tok.lower())
            global_toks.append(tok)

    # Branch-varying tokens -> explicit 'or' alternatives
    varying_per_branch: List[List[str]] = []
    for ps in branch_tok_pairs:
        toks = [tok for f, tok in ps if (f, tok.lower()) not in common_keys]
        if toks:
            varying_per_branch.append(toks)

    base_desc = f"Detect {logsource_category} activity"
    if global_toks:
        base_desc += " matching " + " and ".join(global_toks)
    if varying_per_branch and len(varying_per_branch) == len(branch_aliases_list):
        # Deduplicate identical token lists across observations
        uniq_var: List[str] = []
        seen_v: Set[str] = set()
        for tlist in varying_per_branch:
            joined = " and ".join(tlist)
            if joined.lower() not in seen_v:
                seen_v.add(joined.lower())
                uniq_var.append(joined)
        if len(uniq_var) == 1:
            base_desc += (" with " if global_toks else " matching ") + uniq_var[0]
        elif len(uniq_var) > 1:
            base_desc += (" with " if global_toks else " matching ") + " or ".join(uniq_var)
    return base_desc.strip() + "."


def select_deterministic_baseline_decision(
    *,
    ticket: Dict[str, Any],
    gsel_bundle: GselV2GroundingBundle,
    alias_maps: Dict[str, Any],
    req_bundle: BehavioralRequirementBundle,
    req_mapping: Dict[str, Any],
    feasibility: Dict[str, Any],
) -> Dict[str, Any]:
    """Execute frozen a priori Task 04A deterministic selection policy (0 LLM calls)."""
    t0 = time.monotonic()
    logcat = str(ticket.get("logsource_category") or gsel_bundle.logsource_category or "").strip()
    cand_by_id = {h.candidate_id: h for h in gsel_bundle.behavioral_hypotheses}
    alias_to_cid = dict(alias_maps.get("candidate_alias_to_id") or {})
    map_by_rid = {m["requirement_id"]: m for m in req_mapping["mappings"]}

    def _abstain(reason: str) -> Dict[str, Any]:
        dec = BrgdgSelectionDecision(
            abstain=True,
            identified_requirements=[],
            requirement_to_candidate_mappings=[],
            selected_aliases=[],
            predicate_groups=[],
            global_required_claims=[],
            branch_local_required_claims=[],
            alternative_claim_groups=[],
            requirement_coverage_claims=[],
            unsupported_or_unresolved_requirements=[],
            reduced_scope_explicit=False,
            detection_objective="",
            abstention_or_partial_scope_reason=reason,
        )
        return {
            "decision_origin": TASK04A_VERSION,
            "decision": dec,
            "decision_json": dec.model_dump_json(indent=2),
            "deterministic_selection_latency_s": round(time.monotonic() - t0, 6),
        }

    # 1. Preflight feasibility gate
    if not feasibility.get("deterministic_feasible"):
        fst = str(feasibility.get("feasibility_status") or "NO_FEASIBLE_OBSERVATION_BRANCH")
        return _abstain(f"Deterministic preflight abstention: {fst}")

    # 2. Identify global, branch-local, alternative-group, and unresolved requirements
    global_reqs = [r for r in req_bundle.requirements if r.modality == "GLOBAL_REQUIRED"]
    branch_local_reqs = [r for r in req_bundle.requirements if r.modality == "BRANCH_LOCAL_REQUIRED"]
    unresolved_reqs = [r.requirement_id for r in req_bundle.requirements if r.modality == "UNRESOLVED"]
    alt_groups = list(req_bundle.alternative_groups or [])

    obs_reports = list((feasibility.get("constraint_closure") or {}).get("observation_reports") or [])
    candidate_branches: List[List[str]] = []
    used_parent_path_rids: Set[str] = set()
    req_coverage_map: Dict[str, Set[str]] = {}

    for og in obs_reports:
        if not og.get("requirement_closure_feasible"):
            continue
        obs_cands = {c.get("alias") for c in (og.get("candidates") or []) if c.get("alias")}
        if not obs_cands:
            continue

        # Build per-requirement candidate options in this observation
        slot_options: List[Tuple[str, List[str], bool]] = []
        obs_ok = True
        for req in global_reqs:
            mp = map_by_rid.get(req.requirement_id) or {}
            exact_in_obs = sorted(
                {mc["alias"] for mc in (mp.get("matched_candidates") or []) if mc["alias"] in obs_cands},
                key=lambda a: _cand_rank_key(a, cand_by_id, alias_to_cid),
            )
            if exact_in_obs:
                slot_options.append((req.requirement_id, [exact_in_obs[0]], False))
            else:
                parent_in_obs = sorted(
                    {mc["alias"] for mc in (mp.get("parent_path_only_candidates") or []) if mc["alias"] in obs_cands},
                    key=lambda a: _cand_rank_key(a, cand_by_id, alias_to_cid),
                )
                if parent_in_obs:
                    slot_options.append((req.requirement_id, [parent_in_obs[0]], True))
                else:
                    obs_ok = False
                    break
        if not obs_ok:
            continue

        # Alternative groups: each group offers its member candidates as OR choices (never forced into 1 AND)
        alt_slot_choices: List[Tuple[str, List[str]]] = []
        for grp in alt_groups:
            grp_cands: List[str] = []
            for rid in grp.member_requirement_ids:
                mp = map_by_rid.get(rid) or {}
                for mc in (mp.get("matched_candidates") or []):
                    if mc["alias"] in obs_cands and mc["alias"] not in grp_cands:
                        grp_cands.append(mc["alias"])
            grp_cands.sort(key=lambda a: _cand_rank_key(a, cand_by_id, alias_to_cid))
            if not grp_cands:
                obs_ok = False
                break
            alt_slot_choices.append((grp.group_id, grp_cands))
        if not obs_ok:
            continue

        # Telemetry-aware companion check: ensure C0 satisfaction (e.g. Image paired with cmd/target when needed)
        base_als = [opts[0] for _, opts, _ in slot_options]
        parent_rids_here = [rid for rid, _, is_p in slot_options if is_p]

        alt_combos = list(itertools.product(*[cands for _, cands in alt_slot_choices]))[:MAX_BRANCH_COMBINATIONS_PER_OBS] if alt_slot_choices else [()]
        for combo in alt_combos:
            br_als: List[str] = []
            for a in list(base_als) + list(combo):
                if a not in br_als:
                    br_als.append(a)
            if not br_als:
                continue

            # If telemetry requires companion predicate for C0 (e.g., Image without CommandLine/Target), add highest-ranked companion in obs_cands
            trial_obj = _synthesize_deterministic_objective(
                logsource_category=logcat,
                branch_aliases_list=[br_als],
                cand_by_id=cand_by_id,
                alias_to_cid=alias_to_cid,
            )
            sel_cids = [alias_to_cid[a] for a in br_als if a in alias_to_cid]
            mat = materialize_gsel_v2_candidates(
                ticket_id=str(ticket.get("case_id") or "det"),
                evidence_bundle_id="task04a_det",
                title=str(ticket.get("title") or ""),
                detection_objective=trial_obj,
                logsource_category=logcat,
                selected_candidate_ids=sel_cids,
                condition=" and ".join(sel_cids),
                gsel_bundle=gsel_bundle,
            )
            c0_ok = mat.get("status") == "MATERIALIZED" and mat.get("spec_dict") and verify_task03g_c0(ticket=ticket, spec_dict=mat["spec_dict"], gsel_bundle=gsel_bundle).get("c0_accepted")
            if not c0_ok:
                # Try pairing with highest-ranked non-selected candidate in same observation
                extra_cands = sorted([a for a in obs_cands if a not in br_als], key=lambda a: _cand_rank_key(a, cand_by_id, alias_to_cid))
                for ex in extra_cands[:4]:
                    trial_als = br_als + [ex]
                    trial_obj2 = _synthesize_deterministic_objective(
                        logsource_category=logcat,
                        branch_aliases_list=[trial_als],
                        cand_by_id=cand_by_id,
                        alias_to_cid=alias_to_cid,
                    )
                    trial_cids = [alias_to_cid[a] for a in trial_als if a in alias_to_cid]
                    mat2 = materialize_gsel_v2_candidates(
                        ticket_id=str(ticket.get("case_id") or "det"),
                        evidence_bundle_id="task04a_det",
                        title=str(ticket.get("title") or ""),
                        detection_objective=trial_obj2,
                        logsource_category=logcat,
                        selected_candidate_ids=trial_cids,
                        condition=" and ".join(trial_cids),
                        gsel_bundle=gsel_bundle,
                    )
                    if mat2.get("status") == "MATERIALIZED" and mat2.get("spec_dict") and verify_task03g_c0(ticket=ticket, spec_dict=mat2["spec_dict"], gsel_bundle=gsel_bundle).get("c0_accepted"):
                        br_als = trial_als
                        c0_ok = True
                        break
            if c0_ok:
                candidate_branches.append(br_als)
                used_parent_path_rids.update(parent_rids_here)
                for rid, opts, is_p in slot_options:
                    if not is_p:
                        req_coverage_map.setdefault(rid, set()).add(opts[0])
                for gid, _ in alt_slot_choices:
                    for al in combo:
                        for rid in next(g.member_requirement_ids for g in alt_groups if g.group_id == gid):
                            mp = map_by_rid.get(rid) or {}
                            if any(mc["alias"] == al for mc in (mp.get("matched_candidates") or [])):
                                req_coverage_map.setdefault(rid, set()).add(al)
                if len(candidate_branches) >= MAX_TOTAL_DNF_BRANCHES:
                    break
        if len(candidate_branches) >= MAX_TOTAL_DNF_BRANCHES:
            break

    if not candidate_branches:
        return _abstain("Deterministic selection could not construct a C0-valid observation-local branch.")

    # 3. Compose selected_aliases, global_claims, alternative_groups, & deterministic objective
    selected_aliases: List[str] = []
    for br in candidate_branches:
        for a in br:
            if a not in selected_aliases:
                selected_aliases.append(a)

    branch_sets = [set(br) for br in candidate_branches]
    global_claims = [a for a in selected_aliases if all(a in bs for bs in branch_sets)]

    unsup_rids = sorted(set(unresolved_reqs) | used_parent_path_rids)
    reduced_scope = bool(unsup_rids) or bool(req_bundle.unmatched_clauses)
    reason = ""
    if reduced_scope:
        reason = f"Deterministic baseline partial/reduced scope: unresolved={unsup_rids}, parent_path_only={sorted(used_parent_path_rids)}."

    cov_claims = [
        {"requirement_id": rid, "candidate_aliases": sorted(als)}
        for rid, als in sorted(req_coverage_map.items())
        if als and rid not in unsup_rids
    ] + [
        {"requirement_id": rid, "candidate_aliases": []}
        for rid in unsup_rids
    ]

    det_obj = _synthesize_deterministic_objective(
        logsource_category=logcat,
        branch_aliases_list=candidate_branches,
        cand_by_id=cand_by_id,
        alias_to_cid=alias_to_cid,
    )

    dec = BrgdgSelectionDecision(
        abstain=False,
        identified_requirements=[],
        requirement_to_candidate_mappings=[],
        selected_aliases=selected_aliases,
        predicate_groups=candidate_branches,
        global_required_claims=global_claims,
        branch_local_required_claims=[],
        alternative_claim_groups=[],
        requirement_coverage_claims=cov_claims,
        unsupported_or_unresolved_requirements=unsup_rids,
        reduced_scope_explicit=reduced_scope,
        detection_objective=det_obj,
        abstention_or_partial_scope_reason=reason,
    )
    return {
        "decision_origin": TASK04A_VERSION,
        "decision": dec,
        "decision_json": dec.model_dump_json(indent=2),
        "deterministic_selection_latency_s": round(time.monotonic() - t0, 6),
    }
