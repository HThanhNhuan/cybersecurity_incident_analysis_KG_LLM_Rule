"""Task 03I-C Consolidated Final Methodology Module.

Separately versioned isolated module consolidating:
- Generic typed behavioral candidate extraction (actor vs argument executable roles)
- Observation-local constraint closure & compatibility representation
- Diagnostic lexical requirement support extraction (non-gating)
- Constraint-aware LLM selection payload construction (zero witness/GT leakage)

Preserves all Task 03E, Task 03F, Task 03G, Task 03H, Task 03I-A, and Task 03I-B
modules bit-for-bit untouched.
"""

from __future__ import annotations

import re
from itertools import combinations
from typing import Any, Dict, List, Optional, Set, Tuple

from backend.detection_spec.gsel_v2 import (
    ALLOWED_LOGSOURCE_FIELDS,
    BehavioralHypothesisCandidate,
    GselV2GroundingBundle,
    materialize_gsel_v2_candidates,
)
from backend.services.task03e_recovery import (
    GENERIC_FORBIDDEN_TOKENS,
    _PROSE_STOPWORDS,
    _has_substantive_behavioral_context,
    _sanitize_reference_text_for_tokens,
    _stable_id,
    _token_entailed_in_field,
    extract_task03e_tokens,
)
from backend.services.task03f_recovery import build_task03f_selection_payload
from backend.services.task03g_evaluator import KNOWN_VERIFICATION_REQUIREMENTS, verify_task03g_c0

TASK03I_C_VERSION = "task03i_c_methodology_v1"
_COMMAND_OR_TARGET_FIELDS = {"commandline", "targetobject", "targetfilename", "queryname", "destinationip"}
_TARGET_EXE_RE = re.compile(r"\b[A-Za-z0-9_.-]+\.exe\b", re.IGNORECASE)
_FLAG_RE = re.compile(r"(?:^|\s)([/-][a-z0-9_-]{1,20})\b", re.IGNORECASE)
_EXT_RE = re.compile(r"\.(?:dll|sct|hta|dmp|bat|vbs|ps1|lnk)\b", re.IGNORECASE)

OPERATOR_CASE_SEMANTICS = {
    "contains": "CASE_INSENSITIVE_WINDOWS_STRING",
    "equals": "CASE_INSENSITIVE_WINDOWS_STRING",
    "startswith": "CASE_INSENSITIVE_WINDOWS_STRING",
    "endswith": "CASE_INSENSITIVE_WINDOWS_STRING",
    "re": "CASE_SENSITIVE_REGEX_UNLESS_INLINE_FLAG",
}


def _split_commandline_argv0(cmd_low: str) -> str:
    """Return the argument substring of CommandLine after argv[0]."""
    stripped = cmd_low.lstrip()
    if stripped.startswith('"'):
        end_q = stripped.find('"', 1)
        return stripped[end_q + 1 :] if end_q != -1 else ""
    if stripped.startswith("'"):
        end_q = stripped.find("'", 1)
        return stripped[end_q + 1 :] if end_q != -1 else ""
    parts = stripped.split(None, 1)
    return parts[1] if len(parts) > 1 else ""


def _is_argument_token_in_commandline(tok_low: str, cmd_low: str) -> bool:
    """Return True if tok_low appears in CommandLine argument position (after argv[0])."""
    if not tok_low or not cmd_low:
        return False
    rest = _split_commandline_argv0(cmd_low)
    return bool(re.search(rf"(?:^|[\s\"'\\/=:,]){re.escape(tok_low)}(?=$|[\s\"'\\/:,;])", rest))


def extract_task03i_c_tokens(reference_text: str, *, observed_commandline: str = "") -> List[str]:
    """Extend Task 03E token extraction with generalizable .exe tokens."""
    tokens = list(extract_task03e_tokens(reference_text, observed_commandline=observed_commandline))
    seen_low = {t.lower() for t in tokens}
    clean = _sanitize_reference_text_for_tokens(reference_text)
    for m in _TARGET_EXE_RE.finditer(clean):
        t = m.group(0).strip()
        tl = t.lower()
        if tl in GENERIC_FORBIDDEN_TOKENS or tl in _PROSE_STOPWORDS or tl in seen_low:
            continue
        seen_low.add(tl)
        tokens.append(t)
    return tokens


def build_task03i_c_candidates(
    *,
    logsource_category: str,
    detection_objective: str,
    observed_records: List[Dict[str, Any]],
    reference_records: List[Dict[str, Any]],
) -> GselV2GroundingBundle:
    """Generic typed candidate construction distinguishing actor vs argument-executable roles."""
    allowed_fields = ALLOWED_LOGSOURCE_FIELDS.get(logsource_category, set())
    schema_constraints = {
        "task03i_c_version": TASK03I_C_VERSION,
        "logsource_category": logsource_category,
        "allowed_fields": sorted(allowed_fields),
        "allowed_behavioral_operators": ["endswith", "contains"],
        "requires_observed_entailment": True,
        "requires_reference_support": True,
    }
    hypotheses: List[BehavioralHypothesisCandidate] = []
    rejected: List[Dict[str, Any]] = []
    seen_keys: Set[Tuple[str, ...]] = set()

    if not str(detection_objective or "").strip():
        return GselV2GroundingBundle(
            logsource_category=logsource_category,
            observed_facts=observed_records,
            schema_constraints=schema_constraints,
            reference_guidance=reference_records,
            rejected_candidates=[{"reason": "MISSING_DETECTION_OBJECTIVE"}],
        )

    if logsource_category == "unknown" or not observed_records:
        return GselV2GroundingBundle(
            logsource_category=logsource_category,
            observed_facts=observed_records,
            schema_constraints=schema_constraints,
            reference_guidance=reference_records,
            rejected_candidates=[{"reason": "UNSUPPORTED_OR_EMPTY_OBSERVATION_TELEMETRY"}],
        )

    sanitized_refs: List[Tuple[str, str, str, bool]] = []
    for ref in reference_records:
        rid = str(ref.get("evidence_id") or ref.get("node_id") or "")
        rkind = str(ref.get("record_kind") or "cti_reference")
        raw_rtxt = str(ref.get("canonical_text") or ref.get("description") or "")
        clean_rtxt = _sanitize_reference_text_for_tokens(raw_rtxt)
        is_sub = _has_substantive_behavioral_context(clean_rtxt)
        if rid:
            sanitized_refs.append((rid, rkind, clean_rtxt, is_sub))

    for obs in observed_records:
        ev_id = str(obs.get("evidence_id") or "")
        fields = obs.get("normalized_fields") or {}
        if not ev_id or not isinstance(fields, dict):
            continue
        obs_cmd = str(fields.get("CommandLine") or "")
        obs_exe = str(fields.get("Image") or "").replace("/", "\\").split("\\")[-1].lower()

        for fld, raw_val in fields.items():
            if fld not in allowed_fields or raw_val is None:
                continue
            val_str = str(raw_val)
            val_low = val_str.lower()

            if fld == "Image":
                exe_name = val_str.replace("/", "\\").split("\\")[-1]
                exe_stem = exe_name[:-4] if exe_name.lower().endswith(".exe") else exe_name
                exe_suffix = f"\\{exe_name}"
                stem_pat = re.compile(rf"\b{re.escape(exe_stem)}(?:\.exe)?\b", re.IGNORECASE) if len(exe_stem) >= 4 else None
                supporting_refs = [
                    (rid, is_sub)
                    for rid, _, clean_rtxt, is_sub in sanitized_refs
                    if exe_name.lower() in clean_rtxt.lower()
                    or (stem_pat is not None and bool(stem_pat.search(clean_rtxt)))
                ]
                if not supporting_refs:
                    rejected.append({"field": fld, "value": exe_suffix, "observed_source_ref": ev_id, "reason": "NO_REFERENCE_SUPPORT_FOR_IMAGE_SUFFIX"})
                    continue
                for ref_id, is_sub in supporting_refs:
                    key = (fld, "endswith", exe_suffix.lower(), ev_id, ref_id)
                    if key not in seen_keys:
                        seen_keys.add(key)
                        supp = "LITERAL_REFERENCE_SUPPORT" if is_sub else "LEXICAL_REFERENCE_MENTION_ONLY"
                        hypotheses.append(BehavioralHypothesisCandidate(
                            candidate_id=_stable_id("beh", {"f": fld, "o": "endswith", "v": exe_suffix, "e": ev_id, "r": ref_id}),
                            logsource_category=logsource_category,
                            field=fld,
                            operator="endswith",
                            value=exe_suffix,
                            observed_source_ref=ev_id,
                            observed_source_span=f'{fld} = "{val_str}"',
                            reference_knowledge_id=ref_id,
                            support_strength=supp,
                            verification_status="ELIGIBLE",
                            semantic_justification=f"ACTOR_PROCESS '{exe_suffix}' entailed by '{ev_id}' and corroborated by '{ref_id}' ({supp}).",
                            verification_requirements=["MUST_PAIR_WITH_COMMAND_OR_TARGET_PREDICATE"],
                            scope_and_limitations="Matches actor executable basename; requires behavioral/target predicate.",
                        ))
                continue

            for rid, _, clean_rtxt, is_sub in sanitized_refs:
                ref_toks = extract_task03i_c_tokens(clean_rtxt, observed_commandline=obs_cmd if fld == "CommandLine" else "")
                for tok in ref_toks:
                    tl = tok.lower()
                    if fld == "CommandLine":
                        # Do NOT silently discard a valid argument solely because it shares obs_exe basename;
                        # only skip if it is NOT in argument position (i.e. argv[0] actor echo only).
                        if tl.endswith(".exe"):
                            if not _is_argument_token_in_commandline(tl, val_low):
                                rejected.append({"field": fld, "value": tok, "observed_source_ref": ev_id, "reference_knowledge_id": rid, "reason": "NOT_IN_ARGUMENT_POSITION"})
                                continue
                        elif obs_exe and tl == obs_exe.replace(".exe", "") and not _is_argument_token_in_commandline(tl, val_low):
                            continue
                    if not _token_entailed_in_field(tok, fld, val_low):
                        rejected.append({"field": fld, "value": tok, "observed_source_ref": ev_id, "reference_knowledge_id": rid, "reason": "NOT_ENTAILED_BY_OBSERVED_EVENT"})
                        continue
                    key = (fld, "contains", tl, ev_id, rid)
                    if key not in seen_keys:
                        seen_keys.add(key)
                        supp = "LITERAL_REFERENCE_SUPPORT" if is_sub else "LEXICAL_REFERENCE_MENTION_ONLY"
                        role_desc = "ARGUMENT_EXECUTABLE_INDICATOR" if tl.endswith(".exe") else "BEHAVIORAL_MARKER"
                        hypotheses.append(BehavioralHypothesisCandidate(
                            candidate_id=_stable_id("beh", {"f": fld, "o": "contains", "v": tok, "e": ev_id, "r": rid}),
                            logsource_category=logsource_category,
                            field=fld,
                            operator="contains",
                            value=tok,
                            observed_source_ref=ev_id,
                            observed_source_span=f'{fld} = "{val_str}"',
                            reference_knowledge_id=rid,
                            support_strength=supp,
                            verification_status="ELIGIBLE",
                            semantic_justification=f"{role_desc} '{tok}' in {fld} entailed by '{ev_id}' and corroborated by '{rid}' ({supp}).",
                            verification_requirements=["MUST_PAIR_WITH_IMAGE_PREDICATE_IN_SAME_OBSERVATION"],
                            scope_and_limitations=f"Substring match on {role_desc}; requires Image pairing in same observation.",
                        ))

    return GselV2GroundingBundle(
        logsource_category=logsource_category,
        observed_facts=observed_records,
        schema_constraints=schema_constraints,
        reference_guidance=reference_records,
        behavioral_hypotheses=hypotheses,
        rejected_candidates=rejected,
    )


def _requirements_satisfied_by_subset(subset: List[Any]) -> Dict[str, Any]:
    if not subset:
        return {"closed": False, "unknown_requirements": [], "unsatisfied": ["EMPTY_SUBSET"]}
    obs_refs = {h.observed_source_ref for h in subset}
    ls_cats = {h.logsource_category for h in subset}
    if len(obs_refs) != 1 or len(ls_cats) != 1:
        return {"closed": False, "unknown_requirements": [], "unsatisfied": ["CROSS_OBSERVATION_OR_LOGSOURCE"]}

    unknown_reqs: Set[str] = set()
    unsatisfied: List[str] = []
    for idx, h in enumerate(subset):
        for r in (getattr(h, "verification_requirements", None) or []):
            if r not in KNOWN_VERIFICATION_REQUIREMENTS:
                unknown_reqs.add(r)
                continue
            companions = [subset[j] for j in range(len(subset)) if j != idx]
            comp_fields = {c.field.lower() for c in companions}
            if r == "MUST_PAIR_WITH_IMAGE_PREDICATE_IN_SAME_OBSERVATION" and "image" not in comp_fields:
                unsatisfied.append(f"{h.candidate_id}:{r}")
            elif r == "MUST_PAIR_WITH_COMMAND_OR_TARGET_PREDICATE" and not (comp_fields & _COMMAND_OR_TARGET_FIELDS):
                unsatisfied.append(f"{h.candidate_id}:{r}")

    return {
        "closed": len(unknown_reqs) == 0 and len(unsatisfied) == 0,
        "unknown_requirements": sorted(unknown_reqs),
        "unsatisfied": sorted(set(unsatisfied)),
    }


def analyze_task03i_c_constraint_closure(
    *,
    ticket: Dict[str, Any],
    gsel_bundle: GselV2GroundingBundle,
    alias_maps: Dict[str, Any],
    max_closure_size: int = 3,
) -> Dict[str, Any]:
    """Evaluate 6-level constraint closure and compatibility without exposing witness answers."""
    id_to_alias = alias_maps.get("candidate_id_to_alias") or {}
    ls_cat = str(ticket.get("logsource_category") or gsel_bundle.logsource_category or "")

    by_obs: Dict[str, List[Any]] = {}
    rejected_unknown_req_cands: List[str] = []
    rejected_logsource_cands: List[str] = []

    for h in gsel_bundle.behavioral_hypotheses:
        if h.logsource_category != ls_cat:
            rejected_logsource_cands.append(h.candidate_id)
            continue
        unknown = sorted(set(h.verification_requirements or []) - KNOWN_VERIFICATION_REQUIREMENTS)
        if unknown:
            rejected_unknown_req_cands.append(h.candidate_id)
        by_obs.setdefault(h.observed_source_ref, []).append(h)

    observation_reports: List[Dict[str, Any]] = []
    any_local_role = False
    any_compatible_pair = False
    any_req_closure = False
    any_structural = False
    any_complete_c0 = False

    for obs_id, cands in sorted(by_obs.items()):
        has_img = any(h.field.lower() == "image" for h in cands)
        has_cmd_tgt = any(h.field.lower() in _COMMAND_OR_TARGET_FIELDS for h in cands)
        if has_img or has_cmd_tgt:
            any_local_role = True

        cand_compat: List[Dict[str, Any]] = []
        for idx, h in enumerate(cands):
            reqs = list(h.verification_requirements or [])
            unknown = sorted(set(reqs) - KNOWN_VERIFICATION_REQUIREMENTS)
            companions = [cands[j] for j in range(len(cands)) if j != idx]
            valid_partner_aliases: List[str] = []
            for comp in companions:
                if _requirements_satisfied_by_subset([h, comp])["closed"]:
                    valid_partner_aliases.append(id_to_alias.get(comp.candidate_id, comp.candidate_id))
            if valid_partner_aliases:
                any_compatible_pair = True
            cand_compat.append({
                "alias": id_to_alias.get(h.candidate_id, h.candidate_id),
                "field": h.field,
                "operator": h.operator,
                "operator_case_semantics": OPERATOR_CASE_SEMANTICS.get(h.operator.lower(), "EXACT"),
                "mandatory_companion_roles": reqs,
                "unknown_requirements": unknown,
                "mutually_compatible_partner_aliases": sorted(set(valid_partner_aliases)),
                "has_mutually_compatible_partner": len(valid_partner_aliases) > 0,
            })

        obs_pair_compat = any(c["has_mutually_compatible_partner"] for c in cand_compat)
        obs_closure = False
        obs_structural = False
        obs_c0 = False
        subsets_eval = 0
        total_bounded = sum(
            1 for r in range(1, min(max_closure_size, len(cands)) + 1)
            for _ in combinations(cands, r)
        )
        for r in range(1, min(max_closure_size, len(cands)) + 1):
            for comb in combinations(cands, r):
                subsets_eval += 1
                if not _requirements_satisfied_by_subset(list(comb))["closed"]:
                    continue
                obs_closure = True
                any_req_closure = True
                cids = [x.candidate_id for x in comb]
                mat = materialize_gsel_v2_candidates(
                    ticket_id=ticket["case_id"],
                    evidence_bundle_id=f"p15r_{ticket['case_id']}",
                    title=ticket["title"],
                    detection_objective=ticket["description"],
                    logsource_category=ls_cat,
                    selected_candidate_ids=cids,
                    condition=" and ".join(cids),
                    gsel_bundle=gsel_bundle,
                )
                if mat["status"] == "MATERIALIZED" and mat.get("spec_dict"):
                    c0 = verify_task03g_c0(ticket=ticket, spec_dict=mat["spec_dict"], gsel_bundle=gsel_bundle)
                    if c0.get("branch_support") is True and not c0.get("c0_violations"):
                        obs_structural = True
                        any_structural = True
                    if c0.get("c0_accepted") is True:
                        obs_c0 = True
                        any_complete_c0 = True
                        break
            if obs_c0:
                break

        observation_reports.append({
            "observation_id": obs_id,
            "local_role_availability": {"has_image": has_img, "has_command_or_target": has_cmd_tgt},
            "pair_compatibility": obs_pair_compat,
            "multi_candidate_closure": obs_closure,
            "requirement_closure_feasible": obs_closure,
            "structural_feasible": obs_structural,
            "complete_c0_feasible": obs_c0,
            "max_closure_size": max_closure_size,
            "subsets_evaluated": subsets_eval,
            "total_bounded_subsets": total_bounded,
            "bounded_search_complete": subsets_eval == total_bounded,
            "search_limitation": None if len(cands) <= max_closure_size else f"Observation has {len(cands)} candidates > max_closure_size={max_closure_size}.",
            "candidates": cand_compat,
        })

    return {
        "module_version": TASK03I_C_VERSION,
        "case_id": ticket["case_id"],
        "logsource_category": ls_cat,
        "local_role_availability": any_local_role,
        "candidate_compatibility": any_compatible_pair,
        "requirement_closure": any_req_closure,
        "structural_feasibility": any_structural,
        "complete_c0_feasibility": any_complete_c0,
        "semantic_sufficiency": "NOT_ESTABLISHED_BY_STRUCTURE",
        "rejected_unknown_requirement_candidates": rejected_unknown_req_cands,
        "rejected_logsource_candidates": rejected_logsource_cands,
        "observation_reports": observation_reports,
        "operator_case_semantics": OPERATOR_CASE_SEMANTICS,
    }


def _classify_role_from_evidence(tok: str, observed_facts: List[Dict[str, Any]]) -> str:
    """Distinguish ACTOR_PROCESS, ARGUMENT_EXECUTABLE_INDICATOR, and UNRESOLVED_ROLE from telemetry."""
    tl = tok.lower().strip("\\")
    if tl.endswith(".exe"):
        in_image = False
        in_arg = False
        for obs in observed_facts:
            nf = obs.get("normalized_fields") or {}
            img_base = str(nf.get("Image") or "").replace("/", "\\").split("\\")[-1].lower()
            cmd_low = str(nf.get("CommandLine") or "").lower()
            if img_base == tl:
                in_image = True
            if _is_argument_token_in_commandline(tl, cmd_low):
                in_arg = True
        if in_image and not in_arg:
            return "ACTOR_PROCESS"
        if in_arg:
            return "ARGUMENT_EXECUTABLE_INDICATOR"
        return "UNRESOLVED_ROLE"
    if tl.startswith(("/", "-")) or tl in {"download", "transfer", "add rule", "advfirewall", "firewall", "shadowcopy delete"}:
        return "ACTION_MECHANISM"
    if "\\" in tl or tl.startswith(".") or tl.endswith((".dll", ".sct", ".hta", ".dmp", ".bat")):
        return "TARGET_OR_FILE_INDICATOR"
    return "UNRESOLVED_ROLE"


def extract_task03i_c_lexical_requirements(
    *,
    ticket: Dict[str, Any],
    fus: Dict[str, Any],
    gsel_bundle: GselV2GroundingBundle,
) -> Dict[str, Any]:
    """Diagnostic-only lexical requirement extraction (non-gating, zero executable-name exceptions)."""
    desc = str(ticket.get("description") or "")
    obs_facts = fus.get("observed_facts") or []
    hyps = gsel_bundle.behavioral_hypotheses

    tokens = extract_task03e_tokens(desc)
    for pat in (_TARGET_EXE_RE, _FLAG_RE, _EXT_RE):
        for m in pat.finditer(desc):
            val = m.group(1) if pat is _FLAG_RE else m.group(0)
            if val.lower() not in {t.lower() for t in tokens}:
                tokens.append(val)

    requirements: List[Dict[str, Any]] = []
    for idx, tok in enumerate(tokens, start=1):
        role = _classify_role_from_evidence(tok, obs_facts)
        tl = tok.lower().strip("\\")
        obs_ev_id = None
        for obs in obs_facts:
            blob = " ".join(str(v) for v in (obs.get("normalized_fields") or {}).values()).lower()
            if tl and tl in blob:
                obs_ev_id = str(obs.get("evidence_id") or "")
                break
        compat_cids = [h.candidate_id for h in hyps if tl in h.value.lower()]
        uncertainty = (
            "RESOLVED"
            if (obs_ev_id is not None and compat_cids and role != "UNRESOLVED_ROLE")
            else "UNRESOLVED"
        )
        requirements.append({
            "requirement_id": f"lex_{idx:02d}",
            "role": role,
            "token": tok,
            "observed_evidence_id": obs_ev_id,
            "compatible_candidate_ids": compat_cids,
            "uncertainty_status": uncertainty,
        })

    unresolved_cnt = sum(1 for r in requirements if r["uncertainty_status"] != "RESOLVED")
    return {
        "module_version": TASK03I_C_VERSION,
        "requirements": requirements,
        "resolved_count": len(requirements) - unresolved_cnt,
        "unresolved_count": unresolved_cnt,
        "extracted_lexical_requirement_support": unresolved_cnt == 0 and len(hyps) > 0,
    }


def build_task03i_c_selection_payload(
    *,
    ticket: Dict[str, Any],
    fus: Dict[str, Any],
    gsel_bundle: GselV2GroundingBundle,
    canonical_registry: Dict[str, Any],
    feasibility_summary: Dict[str, Any],
) -> Dict[str, Any]:
    """Build final LLM selection payload with observation-local constraint compatibility (no witnesses)."""
    # Strip any witness fields from feasibility_summary before passing to Task 03F payload builder
    safe_feas = {k: v for k, v in feasibility_summary.items() if k not in ("witness", "direct_witness", "full_path_witness")}
    base = build_task03f_selection_payload(
        ticket=ticket,
        fus=fus,
        canonical_registry=canonical_registry,
        feasibility_summary=safe_feas,
    )
    # Map raw candidate_ids to their canonical Cxx alias via canonical_registry semantic identity
    id_to_alias = dict(base["alias_maps"]["candidate_id_to_alias"])
    auth_aliases = set(base["alias_maps"]["candidate_alias_to_id"].keys())
    sem_to_alias: Dict[Tuple[str, str, str, str], str] = {}
    for cc in (canonical_registry.get("canonical_candidates") or []):
        rep_id = cc.get("representative_candidate_id")
        if rep_id in id_to_alias:
            skey = (
                str(cc.get("observed_source_ref") or ""),
                str(cc.get("field") or "").lower(),
                str(cc.get("operator") or "").lower(),
                str(cc.get("value") or "").lower(),
            )
            sem_to_alias[skey] = id_to_alias[rep_id]

    raw_to_alias: Dict[str, str] = {}
    for h in gsel_bundle.behavioral_hypotheses:
        if h.candidate_id in id_to_alias:
            raw_to_alias[h.candidate_id] = id_to_alias[h.candidate_id]
        else:
            skey = (
                str(h.observed_source_ref or ""),
                str(h.field or "").lower(),
                str(h.operator or "").lower(),
                str(h.value or "").lower(),
            )
            if skey in sem_to_alias:
                raw_to_alias[h.candidate_id] = sem_to_alias[skey]

    closure = analyze_task03i_c_constraint_closure(
        ticket=ticket,
        gsel_bundle=gsel_bundle,
        alias_maps={"candidate_id_to_alias": raw_to_alias},
    )

    # Compact O(N) observation-local compatibility view using strictly authorized canonical Cxx aliases
    obs_view = []
    for og in closure["observation_reports"]:
        img_aliases = list(dict.fromkeys(
            c["alias"] for c in og["candidates"]
            if c["field"].lower() == "image" and not c["unknown_requirements"] and c["alias"] in auth_aliases
        ))
        cmd_tgt_aliases = list(dict.fromkeys(
            c["alias"] for c in og["candidates"]
            if c["field"].lower() in _COMMAND_OR_TARGET_FIELDS and not c["unknown_requirements"] and c["alias"] in auth_aliases
        ))
        obs_view.append({
            "observation_id": og["observation_id"],
            "observation_branch_feasible": og["requirement_closure_feasible"],
            "local_role_availability": og["local_role_availability"],
            "compatible_image_aliases": img_aliases,
            "compatible_command_or_target_aliases": cmd_tgt_aliases,
            "pairing_rule": "Select >=1 from compatible_image_aliases and >=1 from compatible_command_or_target_aliases within the same observation.",
        })
    payload = dict(base["payload"])
    payload["methodology_version"] = TASK03I_C_VERSION
    payload["constraint_compatibility_view"] = {
        "registry_level_feasible": closure["requirement_closure"],
        "cross_observation_conjunction_allowed": False,
        "operator_case_semantics": OPERATOR_CASE_SEMANTICS,
        "observation_groups": obs_view,
        "evidence_limitations": (
            "If an observation group has observation_branch_feasible=false, select from another "
            "observation group where observation_branch_feasible=true; abstain only if "
            "registry_level_feasible=false or no grounded selection matches the incident objective."
        ),
    }
    return {
        "payload": payload,
        "alias_maps": base["alias_maps"],
        "constraint_closure": closure,
    }
