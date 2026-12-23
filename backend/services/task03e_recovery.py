"""Task 03E Consolidated Methodology Recovery Module (Versioned, Opt-In, Zero LLM Calls).

Implements Work Packages A-E:
  - WP A: Generalizable typed candidate extraction (flags, extensions, URLs, 2-gram subcommands, stem-matched executables, registry/file paths)
  - WP B: Canonical candidate registry with full provenance & graph-attribution preservation
  - WP C: Constraint-aware multi-level feasibility gate (structural, grounding, objective, complete C0)
  - WP D: Normalized executable/path stem objective compatibility in C0 + exact Field operator value claims
"""

from __future__ import annotations

import re
from itertools import combinations
from typing import Any, Dict, List, Optional, Set, Tuple

from backend.detection_spec.gsel_v2 import (
    ALLOWED_LOGSOURCE_FIELDS,
    GENERIC_FORBIDDEN_TOKENS,
    BehavioralHypothesisCandidate,
    GselV2GroundingBundle,
    _has_substantive_behavioral_context,
    _sanitize_reference_text_for_tokens,
    _stable_id,
    materialize_gsel_v2_candidates,
)
from backend.detection_spec.task01_semantic_refinement import audit_objective_predicate_consistency
from backend.detection_spec.task03_claim_reconciliation import reconcile_structured_required_claims
from backend.detection_spec.typed_predicate_grounding_c0_v2 import (
    _CONTRADICTORY_LOGSOURCE_OBJECTIVE_MARKERS,
    _ast_to_dnf,
    _check_operator_entailment,
    _collect_ast_identifiers,
    _count_ast_nodes,
    C0_V2_VERSION,
    MAX_AST_NODES,
    MAX_DNF_CLAUSES,
)
from backend.rule_execution.predicate_evaluator import ConditionSyntaxError, parse_condition

TASK03E_VERSION = "task03e_recovery_v1"

_PROSE_STOPWORDS: Set[str] = {
    "the", "and", "for", "with", "from", "that", "this", "into", "over", "under",
    "using", "used", "when", "where", "which", "while", "such", "also", "have",
    "been", "will", "were", "they", "them", "their", "there", "these", "those",
    "windows", "system32", "syswow64", "program", "programdata", "users", "appdata",
    "local", "roaming", "temp", "public", "microsoft", "default", "common",
}

_FIELD_OP_CLAIM_RE = re.compile(
    r"^(Image|CommandLine|ParentImage|ParentCommandLine|TargetObject|TargetFilename|QueryName)\s+"
    r"(equals|contains|endswith|startswith)\s+['\"]?(.+?)['\"]?$",
    flags=re.IGNORECASE,
)


def extract_task03e_tokens(reference_text: str, *, observed_commandline: str = "") -> List[str]:
    """Generalizable extraction of CLI flags, extensions, URL schemes, path markers, and corroborated 2-gram subcommands."""
    # Extract behavioral extensions and URL protocol prefixes before URL-sanitization strips them
    ext_markers = re.findall(
        r"\.(?:dll|hta|sct|vbs|ps1|bat|dmp)\b",
        reference_text or "",
        flags=re.IGNORECASE,
    )
    url_markers = re.findall(r"https?://", reference_text or "", flags=re.IGNORECASE)

    clean = _sanitize_reference_text_for_tokens(reference_text)
    tokens: List[str] = []
    seen_low: Set[str] = set()

    def _add(tok: str) -> None:
        t = tok.strip()
        tl = t.lower()
        if not t or tl in GENERIC_FORBIDDEN_TOKENS or tl in _PROSE_STOPWORDS or tl in seen_low:
            return
        seen_low.add(tl)
        tokens.append(t)

    # 1. Multi-char and single-char CLI flags with strict whitespace/backtick/quote boundaries
    multi_flags = re.findall(
        r"(?:(?<=^)|(?<=[\s`'\"(<]))(--?[A-Za-z0-9_]{2,}|/[A-Za-z0-9_]{2,})(?=$|[\s`'\",.;:)<])",
        clean,
        flags=re.IGNORECASE,
    )
    single_flags = re.findall(
        r"(?:(?<=^)|(?<=[\s`'\"(<]))(/[A-Za-z]|-[A-Za-z])(?=$|[\s`'\",.;:)<])",
        clean,
        flags=re.IGNORECASE,
    )
    # 2. Named files and standalone behavioral extensions (.dll, .hta, .sct, .vbs, .ps1, .bat, .dmp)
    file_markers = re.findall(
        r"[A-Za-z0-9_.-]+\.(?:dll|hta|sct|vbs|ps1|bat|dmp)|\\CurrentVersion\\Run(?:Once)?|\\Start Menu\\Programs\\Startup\\|\\Startup\\|shadowcopy\s+delete",
        clean,
        flags=re.IGNORECASE,
    )

    for tok in multi_flags + single_flags + file_markers + ext_markers + url_markers:
        _add(tok)

    # 4. Corroborated 2-gram command phrases & specific long subcommand tokens (>=8 chars) from observed_commandline
    if observed_commandline:
        obs_words = re.findall(r"[A-Za-z][A-Za-z0-9_]{2,}", observed_commandline)
        clean_low = clean.lower()
        for i in range(len(obs_words) - 1):
            w1, w2 = obs_words[i].lower(), obs_words[i + 1].lower()
            if w1 in _PROSE_STOPWORDS or w2 in _PROSE_STOPWORDS or w1 in GENERIC_FORBIDDEN_TOKENS or w2 in GENERIC_FORBIDDEN_TOKENS:
                continue
            phrase = f"{w1} {w2}"
            if re.search(rf"\b{re.escape(phrase)}\b", clean_low):
                _add(phrase)
        for w in obs_words:
            wl = w.lower()
            if f"/{wl}" in seen_low or f"-{wl}" in seen_low or f"--{wl}" in seen_low:
                continue
            if len(wl) >= 8 and wl not in _PROSE_STOPWORDS and wl not in GENERIC_FORBIDDEN_TOKENS:
                if re.search(rf"\b{re.escape(wl)}\b", clean_low):
                    _add(w)

    return tokens


def _token_entailed_in_field(tok: str, field: str, val_low: str) -> bool:
    """Verify boundary-aware entailment of an extracted token inside an observed field value."""
    tl = tok.lower()
    if tl not in val_low:
        return False
    # Single-char flags (/s, /y, /u) must match at flag boundary inside CommandLine
    if len(tl) == 2 and tl[0] in ("/", "-"):
        return bool(re.search(rf"(?:^|[\s\"']){re.escape(tl)}(?=$|[\s\"':])", val_low))
    return True


def build_task03e_candidates(
    *,
    logsource_category: str,
    detection_objective: str,
    observed_records: List[Dict[str, Any]],
    reference_records: List[Dict[str, Any]],
) -> GselV2GroundingBundle:
    """WP A: Generalizable typed candidate construction preserving full provenance & GSEL V2 contracts."""
    allowed_fields = ALLOWED_LOGSOURCE_FIELDS.get(logsource_category, set())
    schema_constraints = {
        "task03e_version": TASK03E_VERSION,
        "logsource_category": logsource_category,
        "allowed_fields": sorted(allowed_fields),
        "allowed_behavioral_operators": ["endswith", "contains"],
        "requires_observed_entailment": True,
        "requires_reference_support": True,
    }
    hypotheses: List[BehavioralHypothesisCandidate] = []
    unverified_hypotheses: List[BehavioralHypothesisCandidate] = []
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

    # Precompute sanitized reference texts & substantive flags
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
                # Match either full exe_name or stem (len>=4, boundary-matched) in reference text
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
                            semantic_justification=f"Executable suffix '{exe_suffix}' entailed by '{ev_id}' and corroborated by '{ref_id}' ({supp}).",
                            verification_requirements=["MUST_PAIR_WITH_COMMAND_OR_TARGET_PREDICATE"],
                            scope_and_limitations="Matches executable basename; requires behavioral/target predicate.",
                        ))
                continue

            for rid, _, clean_rtxt, is_sub in sanitized_refs:
                ref_toks = extract_task03e_tokens(clean_rtxt, observed_commandline=obs_cmd if fld == "CommandLine" else "")
                for tok in ref_toks:
                    if fld == "CommandLine" and obs_exe and tok.lower() in (obs_exe, obs_exe.replace(".exe", "")):
                        continue
                    if not _token_entailed_in_field(tok, fld, val_low):
                        rejected.append({"field": fld, "value": tok, "observed_source_ref": ev_id, "reference_knowledge_id": rid, "reason": "NOT_ENTAILED_BY_OBSERVED_EVENT"})
                        continue
                    key = (fld, "contains", tok.lower(), ev_id, rid)
                    if key not in seen_keys:
                        seen_keys.add(key)
                        supp = "LITERAL_REFERENCE_SUPPORT" if is_sub else "LEXICAL_REFERENCE_MENTION_ONLY"
                        hypotheses.append(BehavioralHypothesisCandidate(
                            candidate_id=_stable_id("beh", {"f": fld, "o": "contains", "v": tok, "e": ev_id, "r": ref_id if False else rid}),
                            logsource_category=logsource_category,
                            field=fld,
                            operator="contains",
                            value=tok,
                            observed_source_ref=ev_id,
                            observed_source_span=f'{fld} = "{val_str}"',
                            reference_knowledge_id=rid,
                            support_strength=supp,
                            verification_status="ELIGIBLE",
                            semantic_justification=f"Token '{tok}' in {fld} entailed by '{ev_id}' and corroborated by '{rid}' ({supp}).",
                            verification_requirements=["MUST_PAIR_WITH_IMAGE_PREDICATE_IN_SAME_OBSERVATION"],
                            scope_and_limitations="Substring match; requires Image pairing in same observation.",
                        ))

    return GselV2GroundingBundle(
        logsource_category=logsource_category,
        observed_facts=observed_records,
        schema_constraints=schema_constraints,
        reference_guidance=reference_records,
        behavioral_hypotheses=hypotheses,
        unverified_semantic_hypotheses=unverified_hypotheses,
        rejected_candidates=rejected,
    )


def build_canonical_candidate_registry(
    *,
    gsel_bundle: GselV2GroundingBundle,
    reference_records: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """WP B: Deduplicate candidates by verified semantic identity while preserving all provenance & graph attribution."""
    origin_by_ref = {
        str(r.get("evidence_id") or ""): str(r.get("retrieval_origin") or "FLAT")
        for r in (reference_records or [])
    }
    grouped: Dict[Tuple[str, str, str, str, str, Tuple[str, ...]], Dict[str, Any]] = {}
    canonical_to_original: Dict[str, List[str]] = {}

    for h in gsel_bundle.behavioral_hypotheses:
        reqs = tuple(sorted(h.verification_requirements or []))
        ckey = (
            h.logsource_category.lower(),
            h.field.lower(),
            h.operator.lower(),
            h.value.lower(),
            h.observed_source_ref,
            reqs,
        )
        if ckey not in grouped:
            canon_id = _stable_id("canon", {"ls": ckey[0], "f": ckey[1], "o": ckey[2], "v": ckey[3], "obs": ckey[4], "reqs": list(reqs)})
            grouped[ckey] = {
                "canonical_candidate_id": canon_id,
                "representative_candidate_id": h.candidate_id,
                "logsource_category": h.logsource_category,
                "field": h.field,
                "operator": h.operator,
                "value": h.value,
                "observed_source_ref": h.observed_source_ref,
                "verification_requirements": list(reqs),
                "original_candidate_ids": [],
                "supporting_reference_ids": [],
                "flat_reference_ids": [],
                "graph_reference_ids": [],
                "support_strengths": [],
                "has_graph_support": False,
            }
            canonical_to_original[canon_id] = []
        g = grouped[ckey]
        g["original_candidate_ids"].append(h.candidate_id)
        canonical_to_original[g["canonical_candidate_id"]].append(h.candidate_id)
        if h.reference_knowledge_id not in g["supporting_reference_ids"]:
            g["supporting_reference_ids"].append(h.reference_knowledge_id)
            if origin_by_ref.get(h.reference_knowledge_id) == "GRAPH_DISCOVERED":
                g["graph_reference_ids"].append(h.reference_knowledge_id)
                g["has_graph_support"] = True
            else:
                g["flat_reference_ids"].append(h.reference_knowledge_id)
        if h.support_strength not in g["support_strengths"]:
            g["support_strengths"].append(h.support_strength)

    unique_predicates = {
        (g["logsource_category"].lower(), g["field"].lower(), g["operator"].lower(), g["value"].lower())
        for g in grouped.values()
    }
    return {
        "canonical_candidates": list(grouped.values()),
        "canonical_to_original_ids": canonical_to_original,
        "canonical_candidate_count": len(grouped),
        "unique_predicate_count": len(unique_predicates),
        "evidence_support_record_count": len(gsel_bundle.behavioral_hypotheses),
    }


def _normalized_objective_token_match(tok: str, obj_text: str) -> bool:
    """WP D: Boundary-aware normalized executable/path stem matching without weakening specificity."""
    tl = str(tok or "").replace("\\", " ").replace("/", " ").strip().lower()
    if not tl:
        return False
    if len(tl) >= 3 and tl in obj_text:
        return True
    # Normalize executable basename (e.g., powershell.exe -> powershell) with word boundary
    if tl.endswith(".exe") and len(tl) > 8:
        stem = tl[:-4]
        if re.search(rf"\b{re.escape(stem)}\b", obj_text):
            return True
    # Normalize multi-segment path (e.g., "start menu programs startup" -> match trailing segment "startup" if len>=5)
    parts = [p for p in tl.split() if len(p) >= 5 and p not in _PROSE_STOPWORDS]
    if len(parts) >= 2 and re.search(rf"\b{re.escape(parts[-1])}\b", obj_text):
        return True
    return False


def verify_task03e_c0(*, ticket: Dict[str, Any], spec_dict: Dict[str, Any], gsel_bundle: Any) -> Dict[str, Any]:
    """WP D: C0 verification preserving all grounding & pairing contracts with normalized objective stem check."""
    if not str(spec_dict.get("detection_objective") or "").strip() or not str(ticket.get("description") or "").strip():
        return {"c0_version": TASK03E_VERSION, "atomic_support": False, "branch_support": False, "incident_applicable": False, "c0_accepted": False, "c0_violations": [{"code": "MISSING_DETECTION_OBJECTIVE"}], "branch_traces": []}

    ls_cat = str((spec_dict.get("log_source") or {}).get("category") or "")
    if ls_cat != gsel_bundle.logsource_category:
        return {"c0_version": TASK03E_VERSION, "atomic_support": False, "branch_support": False, "incident_applicable": False, "c0_accepted": False, "c0_violations": [{"code": "LOGSOURCE_INCOMPATIBILITY"}], "branch_traces": []}

    if spec_dict.get("filter_conditions"):
        return {"c0_version": TASK03E_VERSION, "atomic_support": False, "branch_support": False, "incident_applicable": False, "c0_accepted": False, "c0_violations": [{"code": "UNVERIFIED_FILTER_CONDITION_IN_C0"}], "branch_traces": []}

    cand_by_id = {h.candidate_id: h for h in gsel_bundle.behavioral_hypotheses}
    obs_by_id = {str(o.get("evidence_id") or ""): o for o in gsel_bundle.observed_facts}
    ref_ids = {str(r.get("evidence_id") or r.get("node_id") or "") for r in gsel_bundle.reference_guidance}

    raw_sels = spec_dict.get("selection_conditions") or []
    if not raw_sels:
        return {"c0_version": TASK03E_VERSION, "atomic_support": False, "branch_support": False, "incident_applicable": False, "c0_accepted": False, "c0_violations": [{"code": "NO_SELECTIONS"}], "branch_traces": []}

    sel_map: Dict[str, Any] = {}
    seen_sids: Set[str] = set()
    for s in raw_sels:
        sid = str(s.get("selection_id") or "")
        if not sid or sid in seen_sids:
            return {"c0_version": TASK03E_VERSION, "atomic_support": False, "branch_support": False, "incident_applicable": False, "c0_accepted": False, "c0_violations": [{"code": "DUPLICATE_OR_EMPTY_SELECTION_ID"}], "branch_traces": []}
        seen_sids.add(sid)
        cand = cand_by_id.get(sid)
        if not cand:
            return {"c0_version": TASK03E_VERSION, "atomic_support": False, "branch_support": False, "incident_applicable": False, "c0_accepted": False, "c0_violations": [{"code": "UNGROUNDED_CANDIDATE"}], "branch_traces": []}
        if str(s.get("field")) != cand.field or str(s.get("operator")) != cand.operator or str(s.get("value")) != cand.value:
            return {"c0_version": TASK03E_VERSION, "atomic_support": False, "branch_support": False, "incident_applicable": False, "c0_accepted": False, "c0_violations": [{"code": "CANDIDATE_TAMPERING_DETECTED"}], "branch_traces": []}
        eids = list(s.get("evidence_ids") or [])
        if cand.observed_source_ref not in eids or cand.reference_knowledge_id not in eids or cand.observed_source_ref not in obs_by_id or cand.reference_knowledge_id not in ref_ids:
            return {"c0_version": TASK03E_VERSION, "atomic_support": False, "branch_support": False, "incident_applicable": False, "c0_accepted": False, "c0_violations": [{"code": "PROVENANCE_MISMATCH_OR_TAMPERED"}], "branch_traces": []}
        obs_val = str((obs_by_id[cand.observed_source_ref].get("normalized_fields") or {}).get(cand.field) or "")
        if not _check_operator_entailment(cand.operator, cand.value, obs_val):
            return {"c0_version": TASK03E_VERSION, "atomic_support": False, "branch_support": False, "incident_applicable": False, "c0_accepted": False, "c0_violations": [{"code": "OBSERVED_ENTAILMENT_FAILED"}], "branch_traces": []}
        if getattr(cand, "verification_status", "ELIGIBLE") == "PENDING_REVIEW" or getattr(cand, "support_strength", "") == "UNVERIFIED_BEHAVIORAL_HYPOTHESIS":
            return {"c0_version": TASK03E_VERSION, "atomic_support": False, "branch_support": False, "incident_applicable": False, "c0_accepted": False, "c0_violations": [{"code": "PENDING_REVIEW_CANDIDATE_CANNOT_BE_ACCEPTED"}], "branch_traces": []}
        sel_map[sid] = cand

    try:
        ast = parse_condition(str(spec_dict.get("condition") or ""))
        if _count_ast_nodes(ast) > MAX_AST_NODES:
            raise ValueError("CONDITION_COMPLEXITY_BOUND_EXCEEDED")
        if sorted(set(_collect_ast_identifiers(ast)) - seen_sids):
            return {"c0_version": TASK03E_VERSION, "atomic_support": True, "branch_support": False, "incident_applicable": False, "c0_accepted": False, "c0_violations": [{"code": "UNKNOWN_CONDITION_IDENTIFIER"}], "branch_traces": []}
        dnf_branches = _ast_to_dnf(ast, max_clauses=MAX_DNF_CLAUSES)
    except (ConditionSyntaxError, ValueError) as exc:
        return {"c0_version": TASK03E_VERSION, "atomic_support": True, "branch_support": False, "incident_applicable": False, "c0_accepted": False, "c0_violations": [{"code": "INVALID_CONDITION", "reason": str(exc)}], "branch_traces": []}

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
            branch_traces.append({"branch_index": b_idx, "supported": True})

    branch_support = len(violations) == 0 and bool(branch_traces)
    obj_text = str(spec_dict.get("detection_objective") or "").strip().lower()
    contra_markers = _CONTRADICTORY_LOGSOURCE_OBJECTIVE_MARKERS.get(ls_cat, ())
    contradictory_obj = any(m in obj_text for m in contra_markers)
    if contradictory_obj:
        violations.append({"code": "OBJECTIVE_LOGSOURCE_INCOMPATIBILITY"})
    obj_compatible = bool(obj_text) and not contradictory_obj and ls_cat in ("process_creation", "registry_event", "file_event", "dns_query", "network_connection")
    has_obj_overlap = any(_normalized_objective_token_match(sel_map[sid].value, obj_text) for sid in sel_map)
    objective_compatibility_status = "GROUNDED_LEXICAL_OVERLAP" if (obj_compatible and has_obj_overlap) else ("INCOMPATIBLE" if not obj_compatible else "PENDING_REVIEW")
    incident_applicable = branch_support and obj_compatible and (objective_compatibility_status == "GROUNDED_LEXICAL_OVERLAP")
    if objective_compatibility_status == "PENDING_REVIEW":
        violations.append({"code": "OBJECTIVE_COMPATIBILITY_PENDING_REVIEW"})

    return {
        "c0_version": TASK03E_VERSION,
        "atomic_support": True,
        "branch_support": branch_support,
        "incident_applicable": incident_applicable,
        "c0_accepted": incident_applicable,
        "objective_compatibility_status": objective_compatibility_status,
        "c0_violations": violations,
        "branch_traces": branch_traces,
    }


def reconcile_task03e_claims(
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
    """WP D: Support exact Field operator value claims in addition to Cxx aliases & Task 01 screening."""
    sel_by_id = {str(s["selection_id"]): s for s in (selection_conditions or [])}
    dnf_branches: List[Tuple[str, ...]] = []
    if condition and sel_by_id:
        try:
            dnf_branches = _ast_to_dnf(parse_condition(condition))
        except Exception:
            dnf_branches = []

    typed_resolved: List[Dict[str, Any]] = []
    remaining_claims: List[str] = []
    for raw_c in (required_detection_claims or []):
        c = str(raw_c).strip()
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
        # Still run objective overclaim screening via audit_objective_predicate_consistency on detection_objective
        obj_audit = audit_objective_predicate_consistency(
            detection_objective=detection_objective,
            selection_conditions=selection_conditions,
            condition=condition,
            structured_claims=None,
        )
        status = "PENDING_REVIEW" if obj_audit.get("status") == "PENDING_REVIEW" else "CONSISTENT"
        return {
            "adapter_version": TASK03E_VERSION,
            "status": status,
            "typed_resolved_claims": typed_resolved,
            "resolved_alias_claims": [],
            "unresolved_required_claims": obj_audit.get("unsupported_required_claims") or ([] if status == "CONSISTENT" else ["DETECTION_OBJECTIVE_PENDING_REVIEW"]),
        }

    return reconcile_structured_required_claims(
        detection_objective=detection_objective,
        required_detection_claims=remaining_claims if typed_resolved else required_detection_claims,
        contextual_notes=contextual_notes,
        alias_maps=alias_maps,
        gsel_bundle=gsel_bundle,
        selection_conditions=selection_conditions,
        condition=condition,
        logsource_category=logsource_category,
    )


def evaluate_task03e_feasibility(
    *,
    ticket: Dict[str, Any],
    gsel_bundle: GselV2GroundingBundle,
    canonical_registry: Dict[str, Any],
) -> Dict[str, Any]:
    """WP C: Bounded multi-level feasibility gate distinguishing structural, grounding, objective, and complete C0."""
    ls_cat = str(ticket.get("logsource_category") or "")
    hyps = gsel_bundle.behavioral_hypotheses
    if ls_cat == "dns_query" and not hyps:
        return {
            "feasibility_class": "UNSUPPORTED_SEMANTICS",
            "structural_feasible": False,
            "grounding_feasible": False,
            "objective_compatible": False,
            "complete_c0_feasible": False,
            "search_complete": True,
            "example_feasible_combo": "",
            "blocker": "DNS statistical/DGA or host-listener semantics unsupported in static predicate grammar",
        }
    if not hyps:
        return {
            "feasibility_class": "EMPTY_REGISTRY",
            "structural_feasible": False,
            "grounding_feasible": False,
            "objective_compatible": False,
            "complete_c0_feasible": False,
            "search_complete": True,
            "example_feasible_combo": "",
            "blocker": "EMPTY_CANDIDATE_REGISTRY",
        }

    by_id = {h.candidate_id: h for h in hyps}
    reps = [by_id[c["representative_candidate_id"]] for c in canonical_registry["canonical_candidates"]]
    # Group representatives by observation_id to avoid cross-observation combinations
    by_obs: Dict[str, List[BehavioralHypothesisCandidate]] = {}
    for h in reps:
        by_obs.setdefault(h.observed_source_ref, []).append(h)

    structural_ok = False
    grounding_ok = False
    objective_ok = False
    c0_ok = False
    example_combo = ""
    last_blocker = ""

    for obs_id, obs_reps in by_obs.items():
        for r in (1, 2, 3):
            if len(obs_reps) < r:
                continue
            for comb in combinations(obs_reps, r):
                cids = [h.candidate_id for h in comb]
                mat = materialize_gsel_v2_candidates(
                    ticket_id=ticket["case_id"],
                    evidence_bundle_id=f"feas3e_{ticket['case_id']}",
                    title=ticket["title"],
                    detection_objective=ticket["description"],
                    logsource_category=ls_cat,
                    selected_candidate_ids=cids,
                    condition=" and ".join(cids),
                    gsel_bundle=gsel_bundle,
                )
                if mat["status"] != "MATERIALIZED" or not mat.get("spec_dict"):
                    continue
                c0 = verify_task03e_c0(ticket=ticket, spec_dict=mat["spec_dict"], gsel_bundle=gsel_bundle)
                if c0.get("branch_support"):
                    structural_ok = True
                    grounding_ok = True
                if c0.get("objective_compatibility_status") == "GROUNDED_LEXICAL_OVERLAP":
                    objective_ok = True
                if c0.get("c0_accepted"):
                    c0_ok = True
                    example_combo = " AND ".join(f"{h.field}:{h.operator}:{h.value}" for h in comb)
                    break
                elif c0.get("c0_violations"):
                    last_blocker = str(c0["c0_violations"][0].get("code") or "")
            if c0_ok:
                break
        if c0_ok:
            break

    if c0_ok:
        fclass = "FEASIBLE_FOR_SELECTION"
    elif not structural_ok:
        fclass = "STRUCTURALLY_INFEASIBLE"
    elif not grounding_ok:
        fclass = "GROUNDING_INFEASIBLE"
    elif not objective_ok:
        fclass = "OBJECTIVE_COMPATIBILITY_PENDING"
    else:
        fclass = "GROUNDING_INFEASIBLE"

    return {
        "feasibility_class": fclass,
        "structural_feasible": structural_ok,
        "grounding_feasible": grounding_ok,
        "objective_compatible": objective_ok,
        "complete_c0_feasible": c0_ok,
        "search_complete": all(len(v) <= 20 for v in by_obs.values()),
        "example_feasible_combo": example_combo,
        "blocker": None if c0_ok else (last_blocker or fclass),
    }
