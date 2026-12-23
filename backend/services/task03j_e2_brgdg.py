"""Task 03J-E2 Targeted Behavioral Verifier Correction Module (Isolated & Versioned).

Preserves all frozen historical Task 03G/03H/03I/03J-A/03J-C/03J-D/03J-E/03J-E1 modules untouched.
Closes P43-P46 identified in Task 03J-E1 Batch 01 without altering prompts, schemas, or C0:
- P43: Boolean-aware objective verification distinguishing globally required claims,
       explicit alternative claim groups ("X or Y"), branch-local claims, and unresolved claims.
- P44: Unified typed claim-to-predicate support function (EXACT_SUPPORT | PARTIAL_SUPPORT |
       UNSUPPORTED | AMBIGUOUS) applied consistently to deterministic and model requirements.
- P45: Safe type-aware Windows/registry path backslash canonicalization preserving raw spans
       and UNC paths while rejecting genuinely conflicting requirements.
- P46: Telemetry-aware objective verification across process_creation, registry_event,
       file_event, network_connection, and dns_query.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Literal, Optional, Set, Tuple

from backend.detection_spec.gsel_v2 import GselV2GroundingBundle
from backend.detection_spec.typed_predicate_grounding_c0_v2 import _ast_to_dnf
from backend.rule_execution.predicate_evaluator import parse_condition
from backend.services.task03g_evaluator import verify_task03g_c0
from backend.services.task03j_a_brgdg import (
    BehavioralRequirementBundle,
    _token_boundary_in_text,
)
from backend.services.task03j_e_brgdg import (
    _is_registry_parent_of,
    _role_field_compatible,
)
from backend.services.task03j_e1_brgdg import (
    _build_alias_to_selection_map_v2,
    _resolve_reference_id_v2,
    extract_indicator_tokens_v3,
)

TASK03J_E2_VERSION = "task03j_e2_brgdg_v1"

SupportOutcome = Literal["EXACT_SUPPORT", "PARTIAL_SUPPORT", "UNSUPPORTED", "AMBIGUOUS"]

_REG_PATH_TOKEN_RE = re.compile(
    r"(?:(?:HKLM|HKCU|HKCR|HKU|HKCC)(?:\\+[^\s,;()\"']+)+|(?:\\[A-Za-z0-9_ .-]+){2,})",
    re.IGNORECASE,
)
_FILE_PATH_TOKEN_RE = re.compile(
    r"(?:[A-Za-z]:\\[^\s,;()\"']+|(?:\\[A-Za-z0-9_ .-]+\\)+|\b(?:Startup|Temp|AppData|System32|ProgramData)\b)",
    re.IGNORECASE,
)
_NET_TOKEN_RE = re.compile(
    r"(?:\b(?:\d{1,3}\.){3}\d{1,3}\b|\bport\s+\d{1,5}\b|\b[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\b)",
    re.IGNORECASE,
)
_PROC_NAME_TOKEN_RE = re.compile(
    r"\b(?:powershell|cmd|certutil|bitsadmin|mshta|regsvr32|rundll32|esentutl|schtasks|netsh|wscript|cscript|reg)\b",
    re.IGNORECASE,
)
_ALT_OR_PAIR_RE = re.compile(r"\bor\b", re.IGNORECASE)


def canonicalize_windows_span(span: str) -> str:
    """P45: Safely collapse LLM JSON double-escaped backslashes while preserving UNC prefixes."""
    s = str(span or "").strip()
    if not s or "\\" not in s:
        return s
    # Preserve leading UNC prefix (\\server\share) if present, only collapsing doubled interior backslashes
    # e.g. HKLM\\\\SOFTWARE\\\\... -> HKLM\SOFTWARE\...
    if "\\\\" in s:
        has_unc = s.startswith("\\\\") and not s.startswith("\\\\\\\\")
        collapsed = re.sub(r"\\{2,}", r"\\", s)
        if has_unc and not collapsed.startswith("\\\\"):
            collapsed = "\\" + collapsed
        return collapsed
    return s


def extract_indicator_tokens_v4(text: str, logsource_category: str = "") -> List[str]:
    """P46: Telemetry-aware indicator extraction across process, registry, file, network, and DNS."""
    raw = str(text or "")
    cat = str(logsource_category or "").lower().strip()
    out: List[str] = []
    seen_low: Set[str] = set()

    def _add(tok: str) -> None:
        t = tok.strip().rstrip(".,;:")
        if not t:
            return
        tl = t.lower()
        if tl in (".e", ".g", ".e.g"):
            return
        if tl not in seen_low:
            seen_low.add(tl)
            out.append(t)

    # 1. Registry paths first (so sub-paths aren't double-extracted as file paths)
    reg_spans: List[str] = []
    for m in _REG_PATH_TOKEN_RE.finditer(raw):
        c_reg = canonicalize_windows_span(m.group(0))
        reg_spans.append(c_reg.lower())
        _add(c_reg)

    # 2. Network & DNS tokens before base TLD matcher (so evil.example.com isn't split into .example)
    net_spans: List[str] = []
    if cat in ("network_connection", "dns_query"):
        for m in _NET_TOKEN_RE.finditer(raw):
            val = m.group(0)
            net_spans.append(val.lower())
            _add(val)

    # 3. Base CLI flags, executables, and extensions
    for t in extract_indicator_tokens_v3(raw):
        tl = t.lower()
        if any(tl in ns and tl != ns for ns in net_spans):
            continue
        _add(t)

    # 4. File paths / directory indicators (skip substrings of already-captured registry paths)
    if cat in ("file_event", "process_creation", "registry_event", ""):
        for m in _FILE_PATH_TOKEN_RE.finditer(raw):
            c_fp = canonicalize_windows_span(m.group(0))
            c_fp_low = c_fp.lower().strip("\\")
            if any(c_fp_low in rs for rs in reg_spans):
                continue
            _add(c_fp)

    # 5. Known Windows binary names without .exe (e.g., "PowerShell" in registry_event/process_creation)
    for m in _PROC_NAME_TOKEN_RE.finditer(raw):
        w = m.group(0)
        if f"{w.lower()}.exe" not in seen_low:
            _add(w)

    return out


def _typed_predicate_matches_token_v4(tok: str, sel: Dict[str, Any], logsource_category: str = "") -> bool:
    """P46: Typed evidence-grounded predicate matching across all 5 telemetry categories."""
    tl = canonicalize_windows_span(tok).lower().strip()
    fld = str(sel.get("field") or "").lower().strip()
    op = str(sel.get("operator") or "").lower().strip()
    val = str(sel.get("value") or "").lower().strip()
    if not val or op not in ("equals", "contains", "endswith", "startswith"):
        return False

    # 1. CLI flags (/d, /y, -f, -enc, /create)
    if tl.startswith("/") or tl.startswith("-"):
        if fld not in ("commandline", "parentcommandline"):
            return False
        return bool(re.search(rf"(?:^|\s){re.escape(tl)}(?:\s|$)", val)) or val == tl

    # 2. Executables / scripts
    if re.search(r"\.(?:exe|dll|hta|sct|vbs|ps1|js|bat)$", tl):
        if fld in ("image", "parentimage", "targetfilename"):
            base = val.replace("/", "\\").split("\\")[-1]
            return base == tl or val.endswith("\\" + tl)
        if fld in ("commandline", "parentcommandline"):
            return bool(re.search(rf"(?:^|[\s\\\"]){re.escape(tl)}(?:$|[\s\\\"])", val))
        return False

    # 3. TLD / domain / IP / port
    if tl.startswith("."):
        if fld in ("queryname", "destinationhostname", "commandline"):
            return val.endswith(tl) or bool(re.search(rf"{re.escape(tl)}(?:$|[\s/])", val))
        return False
    if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", tl):
        return fld in ("destinationip", "sourceip", "commandline") and (val == tl or tl in val)
    if tl.startswith("port "):
        pnum = tl.split()[-1]
        return fld == "destinationport" and val == pnum
    if "." in tl and fld in ("queryname", "destinationhostname"):
        return tl in val or val.lstrip(".") in tl

    # 4. Registry paths (exact or parent-path overlap in TargetObject/Details)
    if tl.startswith(("hklm\\", "hkcu\\", "hkcr\\", "hku\\", "hkcc\\")) or "\\" in tl:
        if fld in ("targetobject", "details", "targetfilename", "commandline"):
            v_norm = val.strip("\\")
            t_norm = tl.strip("\\")
            return v_norm in t_norm or t_norm in v_norm
        return False

    # 5. Folder / target keywords (e.g., "startup" -> \Start Menu\Programs\Startup\)
    if fld in ("targetfilename", "targetobject") and _token_boundary_in_text(tl, val):
        return True

    # 6. Process basename without .exe (e.g., "PowerShell" -> \powershell.exe)
    if fld in ("image", "parentimage"):
        base = val.replace("/", "\\").split("\\")[-1]
        if base == f"{tl}.exe" or base == tl:
            return True

    return False


def _split_disjunctive_objective_claims(
    objective: str,
    logsource_category: str = "",
) -> Tuple[List[str], List[List[str]]]:
    """P43: Separate global tokens from explicit disjunctive alternative token groups.

    Only treats 'or' as an alternative group when both sides of an 'X or Y' phrase
    yield grounded indicator tokens (e.g. '/d or /y', 'evil.dll or bad.sct').
    Does NOT treat 'and/or' or prose 'or' without indicator tokens as alternatives.
    """
    text = str(objective or "").strip()
    all_tokens = extract_indicator_tokens_v4(text, logsource_category)
    if not _ALT_OR_PAIR_RE.search(text):
        return all_tokens, []

    # Look for explicit "<tok1> or <tok2>" patterns using token boundaries
    alt_groups: List[List[str]] = []
    alt_member_lows: Set[str] = set()

    # Split clauses by commas/semicolons/prepositions and inspect "A or B" segments
    # Pattern: token-or-list like "with /d or /y" or "using a.dll, b.dll or c.sct"
    for seg in re.split(r"[.;\n]", text):
        if not _ALT_OR_PAIR_RE.search(seg):
            continue
        # Find local 'X or Y' around 'or'
        parts = re.split(r"\s+\bor\b\s+", seg, flags=re.IGNORECASE)
        if len(parts) < 2:
            continue
        # Compare last token(s) of left part and first token(s) of right part
        left_toks = extract_indicator_tokens_v4(parts[0], logsource_category)
        right_toks = extract_indicator_tokens_v4(parts[1], logsource_category)
        if left_toks and right_toks:
            # Take the rightmost token of left_toks and leftmost token of right_toks
            # (plus any comma-listed sibling tokens of the same kind on the left)
            l_last = left_toks[-1]
            r_first = right_toks[0]
            grp = [l_last, r_first]
            # Verify they aren't identical
            if l_last.lower() != r_first.lower():
                alt_groups.append(grp)
                alt_member_lows.add(l_last.lower())
                alt_member_lows.add(r_first.lower())

    global_tokens = [t for t in all_tokens if t.lower() not in alt_member_lows]
    return global_tokens, alt_groups


def audit_objective_predicate_consistency_v4(
    *,
    detection_objective: str,
    selection_conditions: List[Dict[str, Any]],
    condition: str,
    logsource_category: str = "",
) -> Dict[str, Any]:
    """P43 + P46: Boolean-aware, telemetry-aware objective-predicate consistency audit."""
    sel_by_id = {str(s["selection_id"]): s for s in (selection_conditions or [])}
    dnf_branches: List[Tuple[str, ...]] = []
    if condition and sel_by_id:
        try:
            ast = parse_condition(condition)
            dnf_branches = _ast_to_dnf(ast)
        except Exception:
            dnf_branches = []

    obj = str(detection_objective or "").strip()
    all_toks = extract_indicator_tokens_v4(obj, logsource_category)
    if not obj or not all_toks:
        return {
            "global_tokens": [],
            "alternative_token_groups": [],
            "unresolved_required_claims": [obj] if obj else ["EMPTY_OBJECTIVE"],
            "unsupported_required_claims": [],
            "partial_branch_claims": [],
            "missing_alternative_claims": [],
            "objective_logic_consistent": False,
            "status": "PENDING_REVIEW",
            "blocks_compilation": True,
        }

    global_toks, alt_groups = _split_disjunctive_objective_claims(obj, logsource_category)

    def _tok_in_branch(tok: str, branch: Tuple[str, ...]) -> bool:
        return any(_typed_predicate_matches_token_v4(tok, sel_by_id[sid], logsource_category) for sid in branch if sid in sel_by_id)

    unsupported_required: List[str] = []
    partial_branch_claims: List[str] = []
    missing_alternatives: List[str] = []

    # 1. Global tokens must hold in EVERY DNF branch
    for tok in global_toks:
        if not dnf_branches:
            unsupported_required.append(tok)
            continue
        hits = sum(1 for br in dnf_branches if _tok_in_branch(tok, br))
        if hits == 0:
            unsupported_required.append(tok)
        elif hits < len(dnf_branches):
            partial_branch_claims.append(tok)

    # 2. Explicit alternative groups: EVERY claimed alternative must appear in >=1 branch,
    #    AND EVERY DNF branch must satisfy at least one alternative in the group!
    for grp in alt_groups:
        if not dnf_branches:
            missing_alternatives.extend(grp)
            continue
        for tok in grp:
            if not any(_tok_in_branch(tok, br) for br in dnf_branches):
                missing_alternatives.append(tok)
        if any(not any(_tok_in_branch(tok, br) for tok in grp) for br in dnf_branches):
            partial_branch_claims.append(" OR ".join(grp))

    consistent = (
        bool(dnf_branches)
        and len(unsupported_required) == 0
        and len(partial_branch_claims) == 0
        and len(missing_alternatives) == 0
    )
    return {
        "global_tokens": global_toks,
        "alternative_token_groups": alt_groups,
        "unresolved_required_claims": [],
        "unsupported_required_claims": sorted(set(unsupported_required)),
        "partial_branch_claims": sorted(set(partial_branch_claims)),
        "missing_alternative_claims": sorted(set(missing_alternatives)),
        "objective_logic_consistent": consistent,
        "status": "CONSISTENT" if consistent else "PENDING_REVIEW",
        "blocks_compilation": not consistent,
    }


def evaluate_claim_to_predicate_support(
    *,
    span: str,
    role: str,
    obs_refs: Set[str],
    candidate_aliases: List[str],
    cand_by_id: Dict[str, Any],
    alias_to_cid: Dict[str, str],
    alias_to_sel: Dict[str, str],
    dnf_branches: List[Tuple[str, ...]],
    logsource_category: str,
) -> Dict[str, Any]:
    """P44: Unified typed claim-to-predicate support evaluator for deterministic & model reqs."""
    canon_span = canonicalize_windows_span(span).lower().strip("\\")
    exact_als: Set[str] = set()
    partial_als: Set[str] = set()

    for al in candidate_aliases:
        h = cand_by_id.get(alias_to_cid.get(al, ""))
        if not h:
            continue
        role_ok = _role_field_compatible(role, h.field, h.operator, logsource_category)
        obs_ok = (not obs_refs) or (str(h.observed_source_ref or "") in obs_refs)
        if not (role_ok and obs_ok):
            continue
        val_low = str(h.value or "").lower()
        tok_ok = _token_boundary_in_text(canon_span, val_low) or val_low.strip("\\") == canon_span
        if tok_ok:
            exact_als.add(al)
        elif role == "TARGET" and _is_registry_parent_of(val_low, canonicalize_windows_span(span)):
            partial_als.add(al)

    exact_sels = {alias_to_sel[a] for a in exact_als if a in alias_to_sel}
    partial_sels = {alias_to_sel[a] for a in partial_als if a in alias_to_sel}

    if exact_sels and dnf_branches and all((set(br) & exact_sels) for br in dnf_branches):
        outcome: SupportOutcome = "EXACT_SUPPORT"
    elif (exact_sels and dnf_branches and any((set(br) & exact_sels) for br in dnf_branches)) or (
        partial_sels and dnf_branches and all((set(br) & partial_sels) for br in dnf_branches)
    ):
        outcome = "PARTIAL_SUPPORT"
    else:
        outcome = "UNSUPPORTED"

    return {
        "support_outcome": outcome,
        "exact_aliases": sorted(exact_als),
        "partial_aliases": sorted(partial_als),
        "exact_sels": exact_sels,
        "partial_sels": partial_sels,
    }


def verify_task03j_e2_behavioral_completeness(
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
    """Task 03J-E2 independent post-materialization, post-C0 behavioral verifier (P32-P46)."""
    if not spec_dict:
        return {
            "verifier_version": TASK03J_E2_VERSION,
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
            "verifier_version": TASK03J_E2_VERSION,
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
            "verifier_version": TASK03J_E2_VERSION,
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
            "verifier_version": TASK03J_E2_VERSION,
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

    # 3. P32: Provenance-aware selection_id mapping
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

    # 3b. P33 + P45: Canonical requirement identity & provenance validation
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
        raw_span = str(ird.get("source_span") or "").strip()
        canon_span = canonicalize_windows_span(raw_span)
        ird["canonical_source_span"] = canon_span
        obs_refs = [str(x) for x in (ird.get("observed_refs") or [])]
        ref_ids = [str(x) for x in (ird.get("reference_ids") or [])]

        if rid in model_req_by_id:
            violations.append(f"DUPLICATE_MODEL_REQUIREMENT_ID:{rid}")
            continue
        if rid in det_req_by_id:
            det_r = det_req_by_id[rid]
            det_canon = canonicalize_windows_span(det_r.source_text_span).lower()
            if det_canon != canon_span.lower() or det_r.role != str(ird.get("role") or ""):
                violations.append(f"MODEL_REQUIREMENT_ID_COLLISION:{rid}")
                continue
        if not canon_span or (raw_span.lower() not in ticket_text_low and canon_span.lower() not in ticket_text_low):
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

    seen_unsup: Set[str] = set()
    for urid in declared_unsupported_reqs:
        if urid in seen_unsup:
            violations.append(f"DUPLICATE_UNSUPPORTED_REQUIREMENT_ID:{urid}")
        seen_unsup.add(urid)
    unsup_set = set(str(x) for x in (declared_unsupported_reqs or []))

    # P44: Unified claim-to-predicate support for model requirements
    model_support_by_id: Dict[str, Dict[str, Any]] = {}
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
            # When explicitly declared unsupported with reduced_scope_explicit, check selected_aliases for parent-path PARTIAL_SUPPORT
            als_to_check = c_als if c_als else (selected_aliases if (rid in unsup_set and reduced_scope_explicit) else [])
            sup = evaluate_claim_to_predicate_support(
                span=str(ird.get("canonical_source_span") or ird.get("source_span") or ""),
                role=str(ird.get("role") or ""),
                obs_refs=set(str(x) for x in (ird.get("observed_refs") or [])),
                candidate_aliases=als_to_check,
                cand_by_id=cand_by_id,
                alias_to_cid=alias_to_cid,
                alias_to_sel=alias_to_sel,
                dnf_branches=dnf_branches,
                logsource_category=req_bundle.logsource_category,
            )
            # If c_als was empty (explicitly unsupported), only allow PARTIAL_SUPPORT (parent-path), never silent EXACT_SUPPORT
            if not c_als and sup["support_outcome"] == "EXACT_SUPPORT":
                sup["support_outcome"] = "UNSUPPORTED"
            model_support_by_id[rid] = sup
            if sup["support_outcome"] == "UNSUPPORTED":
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

    # 6. Validate LLM-declared alternative_claim_groups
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

    # 7. Validate requirement_coverage_claims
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
        m_sup = model_support_by_id.get(rid) or {}
        allowed_for_req = (
            {mc["alias"] for mc in (map_by_rid.get(rid) or {}).get("matched_candidates") or []}
            | set(m_sup.get("exact_aliases") or [])
            | (set(m_sup.get("partial_aliases") or []) if reduced_scope_explicit else set())
        )
        if not set(c_als).issubset(allowed_for_req):
            violations.append(f"REQUIREMENT_COVERAGE_SEMANTIC_MISMATCH:{rid}:{c_als}")

    for urid in declared_unsupported_reqs:
        if urid not in valid_req_ids:
            violations.append(f"INVALID_UNSUPPORTED_REQUIREMENT_ID:{urid}")

    # 8. P43 + P46: Boolean-aware, telemetry-aware generated objective consistency
    obj_audit = audit_objective_predicate_consistency_v4(
        detection_objective=generated_objective,
        selection_conditions=sel_conds,
        condition=cond_str,
        logsource_category=req_bundle.logsource_category,
    )
    gen_obj_consistent = bool(obj_audit.get("objective_logic_consistent"))
    if not gen_obj_consistent:
        if obj_audit.get("unresolved_required_claims"):
            violations.append("UNRESOLVED_GENERATED_OBJECTIVE_NO_EXTRACTABLE_TOKENS")
            scope_diags.append("OBJECTIVE_UNRESOLVED_NO_EXTRACTABLE_TOKENS")
        else:
            over = (
                obj_audit.get("unsupported_required_claims")
                or obj_audit.get("missing_alternative_claims")
                or obj_audit.get("partial_branch_claims")
            )
            violations.append(f"OBJECTIVE_OVERCLAIM:{over}")
            scope_diags.append("OBJECTIVE_CLAIMS_UNSELECTED_OR_PARTIAL_FLAG")

    # 9. P44: Unified requirement coverage for deterministic & model requirements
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
        sup = model_support_by_id.get(ir_id) or {"support_outcome": "UNSUPPORTED", "exact_sels": set(), "partial_sels": set()}
        outc = sup["support_outcome"]
        if mod == "GLOBAL_REQUIRED":
            if outc == "EXACT_SUPPORT":
                pass
            elif outc == "PARTIAL_SUPPORT" and sup["partial_sels"] and not sup["exact_sels"]:
                parent_path_only_reqs.append(ir_id)
                if not reduced_scope_explicit:
                    missing_mandatory_reqs.append(ir_id)
                    violations.append(f"MODEL_REDUCED_SCOPE_NOT_EXPLICIT:{ir_id}")
                else:
                    scope_diags.append(f"MODEL_PARENT_PATH_REDUCED_SCOPE:{ir_id}")
            else:
                missing_mandatory_reqs.append(ir_id)
                violations.append(f"MISSING_MODEL_GLOBAL_REQUIREMENT:{ir_id}")
        elif mod == "BRANCH_LOCAL_REQUIRED":
            if not (sup["exact_sels"] and dnf_branches and any(set(br) & sup["exact_sels"] for br in dnf_branches)):
                missing_mandatory_reqs.append(ir_id)
                violations.append(f"BRANCH_LOCAL_MODEL_REQUIREMENT_UNSATISFIED:{ir_id}")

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
        "verifier_version": TASK03J_E2_VERSION,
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
