"""Task 03J-E Root-Cause Corrective BRG-DG Module (Isolated & Versioned).

Addresses P32-P37 identified in Task 03J-D without modifying any frozen historical
methodology, C0 grounding, dataset, or ground-truth modules:
- P32: Observation- and candidate-provenance-aware selection_id mapping with ambiguity detection
- P33: Explicit frozen request-local reference alias map (R01 -> canonical evidence_id)
       and optional unambiguous rank compatibility for offline historical reprocessing
- P34: Strict unsupported/unresolved requirement contract (empty candidate_aliases allowed
       ONLY when explicitly declared unsupported/unresolved, never satisfying mandatory reqs)
- P35: Registry key/value granularity distinction (exact leaf target vs parent-path detector)
- P36: Telemetry-aware role-to-field compatibility across process_creation, file_event,
       registry_event, network_connection, and dns_query
- P37: Context-aware objective flag tokenization (hyphenated English words != CLI switches)

Zero LLM inference. Zero case-ID-specific rules.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Set, Tuple

from backend.detection_spec.gsel_v2 import GselV2GroundingBundle
from backend.detection_spec.task01_semantic_refinement import (
    _typed_predicate_matches_token,
)
from backend.detection_spec.typed_predicate_grounding_c0_v2 import _ast_to_dnf
from backend.rule_execution.predicate_evaluator import parse_condition
from backend.services.task03g_evaluator import verify_task03g_c0
from backend.services.task03i_c_methodology import (
    analyze_task03i_c_constraint_closure,
    build_task03i_c_selection_payload,
)
from backend.services.task03j_a_brgdg import (
    AlternativeGroup,
    BehavioralRequirement,
    BehavioralRequirementBundle,
    BRGDG_REQUIRED_TOP_LEVEL_FIELDS,
    _ACTION_KEYWORDS,
    _CLAUSE_BOILERPLATE_RE,
    _CLAUSE_SPLIT_RE,
    _DISJUNCTIVE_RE,
    _EXE_RE,
    _EXT_OR_PATH_RE,
    _TEMPORAL_STAT_RE,
    _normalize_span,
    _obs_entails_token,
    _token_boundary_in_text,
    build_brgdg_response_schema,
    compute_task03j_a_kg_requirement_attribution,
)

TASK03J_E_VERSION = "task03j_e_brgdg_v1"

# P37: Context-aware CLI switch regex — never split hyphenated English words like "command-line"
_CLI_FLAG_V2_RE = re.compile(
    r"(?:(?<=^)|(?<=[\s\"'(]))((?:--?[A-Za-z][A-Za-z0-9_-]{0,19})|(?:/[A-Za-z][A-Za-z0-9_]{1,19}))(?=$|[\s\"',;.)])"
)
_INDICATOR_TOKENS_V2_RE = re.compile(
    r"(?:(?<![A-Za-z0-9_])--?[A-Za-z0-9_]{2,}|(?<![A-Za-z0-9_./:-])/[A-Za-z0-9_]{2,}|[A-Za-z0-9_.-]+\.(?:exe|dll|hta|sct|vbs|ps1|js|bat)|\.[a-z]{2,10}\b)",
    re.IGNORECASE,
)

# P36: Telemetry-aware role-to-field compatibility
_TELEMETRY_ROLE_FIELDS: Dict[str, Dict[str, Set[str]]] = {
    "process_creation": {
        "ACTOR": {"image"},
        "ACTION": {"commandline", "parentcommandline", "image"},
        "TARGET": {"commandline", "parentcommandline", "targetfilename", "targetobject"},
        "CONTEXT": {"parentimage", "parentcommandline", "commandline", "targetfilename", "targetobject"},
    },
    "file_event": {
        "ACTOR": {"image"},
        "ACTION": {"targetfilename", "image", "commandline"},
        "TARGET": {"targetfilename", "image"},
        "CONTEXT": {"image", "targetfilename"},
    },
    "registry_event": {
        "ACTOR": {"image"},
        "ACTION": {"targetobject", "details", "eventtype", "image"},
        "TARGET": {"targetobject", "details"},
        "CONTEXT": {"image", "targetobject"},
    },
    "network_connection": {
        "ACTOR": {"image"},
        "ACTION": {"destinationip", "destinationhostname", "destinationport", "initiated", "image"},
        "TARGET": {"destinationip", "destinationhostname", "destinationport"},
        "CONTEXT": {"image", "sourceip", "destinationhostname"},
    },
    "dns_query": {
        "ACTOR": {"image"},
        "ACTION": {"queryname", "image"},
        "TARGET": {"queryname"},
        "CONTEXT": {"image", "queryname"},
    },
}
_DEFAULT_ROLE_FIELDS: Dict[str, Set[str]] = {
    "ACTOR": {"image"},
    "ACTION": {"commandline", "targetfilename", "targetobject", "queryname", "destinationip"},
    "TARGET": {"commandline", "targetfilename", "targetobject", "queryname", "destinationip", "destinationhostname"},
    "CONTEXT": {"parentimage", "parentcommandline", "commandline", "targetfilename", "targetobject"},
}

_REG_PATH_RE = re.compile(r"^(?:hklm|hkcu|hkcr|hku|hkcc)?\\?.*\\([^\\]+)$", re.IGNORECASE)

TASK03J_E_BRGDG_SYSTEM_PROMPT = """You are a precision cybersecurity detection-engineering agent operating under Behavioral Requirement-Guided Detection Generation (BRG-DG).
Respond strictly with a single JSON object matching the BrgdgSelectionDecision schema. Do NOT output markdown, prose outside JSON, or legacy field names.

REQUIRED TOP-LEVEL JSON FIELDS (ALL 14 MUST BE PRESENT):
- "abstain": boolean. Set true only when no grounded, incident-relevant single-event Sigma rule can be constructed from the authorized candidates.
- "identified_requirements": list of {"requirement_id", "role", "source_span", "observed_refs", "reference_ids", "modality"}. Roles: ACTOR, ACTION, TARGET, CONTEXT, TELEMETRY_CONSTRAINT. Modalities: GLOBAL_REQUIRED, BRANCH_LOCAL_REQUIRED, ALTERNATIVE_GROUP_MEMBER, OPTIONAL, UNRESOLVED. Use only exact spans from the incident ticket, authorized observation IDs, and authorized reference aliases (R01, R02, ...) or canonical evidence_ids from reference_guidance; do not fabricate missing evidence or cite bare rank numbers.
- "requirement_to_candidate_mappings": list of {"requirement_id", "candidate_aliases", "mapping_rationale"} mapping requirements strictly to authorized canonical aliases (Cxx). Use candidate_aliases: [] only for requirements explicitly listed in unsupported_or_unresolved_requirements.
- "selected_aliases": list of all authorized canonical candidate aliases (Cxx) used in predicate_groups. Must be empty if abstain=true, and must equal the union of aliases in predicate_groups if abstain=false.
- "predicate_groups": list of DNF conjunction branches (e.g. [["C01", "C02"], ["C01", "C03"]]), where each branch pairs compatible predicates within the SAME observation. Must be empty if abstain=true, and nonempty if abstain=false.
- "global_required_claims": list of Cxx aliases that must hold in every DNF branch.
- "branch_local_required_claims": list of {"alias", "branch_index"} for branch-specific claims.
- "alternative_claim_groups": list of {"group_id", "member_aliases", "branch_indices", "justification"} only when explicit disjunctive intent is supported.
- "requirement_coverage_claims": list of {"requirement_id", "candidate_aliases"} declaring which selected aliases satisfy which requirements. Use candidate_aliases: [] ONLY when the requirement_id is in unsupported_or_unresolved_requirements.
- "unsupported_or_unresolved_requirements": list of requirement_id strings that cannot be grounded or represented in single-event Sigma grammar (including exact leaf registry/file targets when only a parent key/directory candidate exists).
- "reduced_scope_explicit": boolean. Set true whenever the selected rule covers only a subset or coarser parent-path granularity of the original incident requirements.
- "detection_objective": concise, non-empty string describing what the selected rule actually detects (required and non-empty when abstain=false; empty string allowed only when abstain=true).
- "evidence_utilization_and_graph_citations": {"graph_evidence_aliases": [Gxx...], "reference_utilization_summary": "...", "graph_evidence_used": boolean}. Cite only authorized Gxx aliases if actually used.
- "abstention_or_partial_scope_reason": non-empty explanation when abstain=true or reduced_scope_explicit=true; empty string otherwise."""


def build_task03j_e_ollama_chat_payload(
    user_prompt: str,
    runtime_config: Dict[str, Any],
    schema_dict: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Isolated Task 03J-E BRG-DG Ollama /api/chat payload builder."""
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


def extract_indicator_tokens_v2(text: str) -> List[str]:
    """P37: Context-aware indicator extraction that does not split hyphenated English words."""
    toks = _INDICATOR_TOKENS_V2_RE.findall(text or "")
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


def audit_objective_predicate_consistency_v2(
    *,
    detection_objective: str,
    selection_conditions: List[Dict[str, Any]],
    condition: str,
    structured_claims: Optional[Dict[str, List[str]]] = None,
) -> Dict[str, Any]:
    """P37: Objective-predicate consistency using context-aware indicator tokenization."""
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
        toks = extract_indicator_tokens_v2(cl)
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


def _role_field_compatible(role: str, field: str, operator: str, logsource_category: str) -> bool:
    """P36: Telemetry-aware role-to-field compatibility check."""
    fld = str(field or "").lower().strip()
    op = str(operator or "").lower().strip()
    if op not in ("endswith", "contains", "equals", "startswith"):
        return False
    cat = str(logsource_category or "").lower().strip()
    allowed_map = _TELEMETRY_ROLE_FIELDS.get(cat, _DEFAULT_ROLE_FIELDS)
    allowed = allowed_map.get(role, set())
    if role == "ACTOR":
        return fld in allowed and op in ("endswith", "equals")
    return fld in allowed


def _is_registry_parent_of(candidate_val: str, req_span: str) -> bool:
    """P35: Return True when candidate_val is a strict parent-key prefix of req_span (e.g. \\Run vs HKLM\\...\\Run\\Updater)."""
    c_norm = candidate_val.lower().strip().rstrip("\\")
    r_norm = req_span.lower().strip().rstrip("\\")
    if not c_norm or not r_norm:
        return False
    if not ("\\" in r_norm and ("hklm\\" in r_norm or "hkcu\\" in r_norm or "hkcr\\" in r_norm or "\\run" in r_norm)):
        return False
    if r_norm == c_norm or r_norm.endswith(c_norm):
        return False
    c_tail = c_norm.lstrip("\\")
    if not c_tail:
        return False
    # Check if c_tail appears as a parent path segment before the final leaf component
    r_parts = [p for p in r_norm.split("\\") if p]
    c_parts = [p for p in c_tail.split("\\") if p]
    if len(r_parts) <= len(c_parts):
        return False
    # Match c_parts as a contiguous slice strictly before the last leaf element
    for i in range(0, len(r_parts) - len(c_parts)):
        if r_parts[i : i + len(c_parts)] == c_parts:
            return True
    return False


def extract_behavioral_requirements_v2(
    *,
    ticket: Dict[str, Any],
    gsel_bundle: Optional[GselV2GroundingBundle] = None,
    fus: Optional[Dict[str, Any]] = None,
) -> BehavioralRequirementBundle:
    """P25 + P35/P36/P37: Extract typed behavioral requirements with telemetry-aware semantics."""
    title = str(ticket.get("title") or "").strip()
    desc = str(ticket.get("description") or "").strip()
    combined_text = f"{title}. {desc}".strip()
    logcat = str(ticket.get("logsource_category") or (gsel_bundle.logsource_category if gsel_bundle else "") or "").strip()
    obs_facts = list((fus or {}).get("observed_facts") or (gsel_bundle.observed_facts if gsel_bundle else []) or [])

    reqs: List[BehavioralRequirement] = []
    alt_groups: List[AlternativeGroup] = []
    seen_spans: Set[str] = set()
    req_idx = 0

    def next_id() -> str:
        nonlocal req_idx
        req_idx += 1
        return f"REQ_{req_idx:02d}"

    # 1. Temporal/statistical/multi-event requirements outside single-event Sigma grammar
    for m in _TEMPORAL_STAT_RE.finditer(combined_text):
        sp = _normalize_span(m.group(0))
        if sp.lower() in seen_spans:
            continue
        seen_spans.add(sp.lower())
        reqs.append(
            BehavioralRequirement(
                requirement_id=next_id(),
                role="TELEMETRY_CONSTRAINT",
                source_text_span=sp,
                observed_evidence_refs=[],
                expected_telemetry_semantics="MULTI_EVENT_OR_STATISTICAL_OUTSIDE_SINGLE_EVENT_SIGMA",
                modality="UNRESOLVED",
                uncertainty_status="EXPLICIT",
                explanation_and_limitations="Temporal, threshold, or statistical condition cannot be represented in single-event Sigma.",
            )
        )

    # 2. Extract explicit executable names
    for m in _EXE_RE.finditer(combined_text):
        sp = _normalize_span(m.group(1))
        if sp.lower() in seen_spans:
            continue
        seen_spans.add(sp.lower())
        obs_ids, flds, _ = _obs_entails_token(obs_facts, sp)
        role = "ACTOR" if "image" in flds else "TARGET"
        exp_fld = "Image" if role == "ACTOR" else ("TargetFilename" if "targetfilename" in flds else "CommandLine")
        reqs.append(
            BehavioralRequirement(
                requirement_id=next_id(),
                role=role,
                source_text_span=sp,
                observed_evidence_refs=obs_ids,
                expected_telemetry_semantics=f"{logcat}:{exp_fld}:endswith_or_contains:{sp.lower()}",
                modality="GLOBAL_REQUIRED" if obs_ids else "UNRESOLVED",
                uncertainty_status="EXPLICIT" if obs_ids else "UNCERTAIN",
                explanation_and_limitations=(
                    "Entailed by authorized observation facts."
                    if obs_ids
                    else f"Ticket mentions '{sp}' without direct grounding in authorized observations."
                ),
            )
        )

    # 3. P37-safe CLI flags (do not split hyphenated English words)
    for m in _CLI_FLAG_V2_RE.finditer(combined_text):
        sp = _normalize_span(m.group(1))
        if sp.lower() in seen_spans or len(sp) < 2:
            continue
        obs_ids, flds, _ = _obs_entails_token(obs_facts, sp)
        if not obs_ids and sp.lower() not in combined_text.lower():
            continue
        seen_spans.add(sp.lower())
        reqs.append(
            BehavioralRequirement(
                requirement_id=next_id(),
                role="ACTION",
                source_text_span=sp,
                observed_evidence_refs=obs_ids,
                expected_telemetry_semantics=f"{logcat}:CommandLine:contains:{sp}",
                modality="GLOBAL_REQUIRED" if obs_ids else "UNRESOLVED",
                uncertainty_status="EXPLICIT" if obs_ids else "UNCERTAIN",
                explanation_and_limitations=(
                    "Explicit CLI switch/flag in ticket entailed in CommandLine."
                    if obs_ids
                    else f"CLI switch '{sp}' in ticket is not entailed in authorized observations."
                ),
            )
        )

    # 4. Target paths / extensions / registry keys (P35: keep exact registry leaf distinct)
    for m in _EXT_OR_PATH_RE.finditer(combined_text):
        sp = _normalize_span(m.group(0))
        if sp.lower() in seen_spans:
            continue
        seen_spans.add(sp.lower())
        obs_ids, flds, _ = _obs_entails_token(obs_facts, sp)
        tgt_fld = next((f for f in ("targetfilename", "targetobject", "commandline") if f in flds), "TargetFilename_or_CommandLine")
        reqs.append(
            BehavioralRequirement(
                requirement_id=next_id(),
                role="TARGET",
                source_text_span=sp,
                observed_evidence_refs=obs_ids,
                expected_telemetry_semantics=f"{logcat}:{tgt_fld}:contains:{sp.lower()}",
                modality="GLOBAL_REQUIRED" if obs_ids else "UNRESOLVED",
                uncertainty_status="EXPLICIT" if obs_ids else "UNCERTAIN",
                explanation_and_limitations=(
                    "Explicit target path/extension/registry artifact entailed in observations."
                    if obs_ids
                    else f"Target artifact '{sp}' not directly entailed in authorized observations."
                ),
            )
        )

    # 5. P36: Telemetry-aware action keywords
    low_text = combined_text.lower()
    for kw in _ACTION_KEYWORDS:
        if _token_boundary_in_text(kw, low_text) and kw not in seen_spans:
            obs_ids, flds, _ = _obs_entails_token(obs_facts, kw)
            if obs_ids:
                seen_spans.add(kw)
                # In file_event / registry_event, keywords like 'startup' in TargetFilename/TargetObject represent TARGET or ACTION in those fields
                if logcat.lower() in ("file_event", "registry_event") and "commandline" not in flds:
                    role = "TARGET"
                else:
                    role = "ACTION"
                reqs.append(
                    BehavioralRequirement(
                        requirement_id=next_id(),
                        role=role,
                        source_text_span=kw,
                        observed_evidence_refs=obs_ids,
                        expected_telemetry_semantics=f"{logcat}:{'/'.join(sorted(flds))}:contains:{kw}",
                        modality="GLOBAL_REQUIRED",
                        uncertainty_status="EXPLICIT",
                        explanation_and_limitations="Action/behavior keyword present in ticket and entailed in authorized observation.",
                    )
                )

    # 6. Alternative groups only when explicit disjunctive marker joins two same-role requirements in the same clause
    raw_clauses = [c.strip() for c in _CLAUSE_SPLIT_RE.split(desc or title) if c.strip()]
    alt_idx = 0
    for clause in raw_clauses:
        if not _DISJUNCTIVE_RE.search(clause):
            continue
        clause_low = clause.lower()
        clause_reqs = [
            r for r in reqs
            if r.modality == "GLOBAL_REQUIRED" and _token_boundary_in_text(r.source_text_span, clause_low)
        ]
        by_role: Dict[str, List[BehavioralRequirement]] = {}
        for r in clause_reqs:
            by_role.setdefault(r.role, []).append(r)
        for role_k, members in by_role.items():
            if len(members) >= 2 and role_k in ("ACTION", "TARGET"):
                alt_idx += 1
                gid = f"ALT_GRP_{alt_idx:02d}"
                for mr in members:
                    mr.modality = "ALTERNATIVE_GROUP_MEMBER"
                    mr.alternative_group_id = gid
                alt_groups.append(
                    AlternativeGroup(
                        group_id=gid,
                        semantic_intent=f"explicit_disjunctive_{role_k.lower()}",
                        member_requirement_ids=[mr.requirement_id for mr in members],
                        justification=f"Explicit disjunctive marker in clause '{clause[:100]}' joins same-role spans.",
                    )
                )

    # 7. Preserve unmatched substantive clauses as UNRESOLVED
    matched_spans_low = [r.source_text_span.lower() for r in reqs]
    unmatched_clauses: List[str] = []
    for clause in raw_clauses:
        cl_low = clause.lower()
        if len(cl_low) < 12 or _CLAUSE_BOILERPLATE_RE.match(cl_low):
            continue
        if not any(sp in cl_low for sp in matched_spans_low):
            unmatched_clauses.append(clause)
            reqs.append(
                BehavioralRequirement(
                    requirement_id=next_id(),
                    role="TELEMETRY_CONSTRAINT",
                    source_text_span=clause[:120],
                    observed_evidence_refs=[],
                    expected_telemetry_semantics="UNMATCHED_INCIDENT_CLAUSE",
                    modality="UNRESOLVED",
                    uncertainty_status="UNCERTAIN",
                    explanation_and_limitations="Substantive incident clause not captured by deterministic lexical/telemetry extractors.",
                )
            )

    if not reqs or unmatched_clauses or any(r.modality == "UNRESOLVED" for r in reqs):
        status = "PARTIAL_OR_UNCERTAIN"
    else:
        status = "DETERMINISTIC_HINTS_COMPLETE"

    return BehavioralRequirementBundle(
        schema_version=TASK03J_E_VERSION,
        logsource_category=logcat,
        original_incident_objective=f"{title}: {desc}".strip(": "),
        extraction_completeness_status=status,
        unmatched_clauses=unmatched_clauses,
        requirements=reqs,
        alternative_groups=alt_groups,
    )


def map_requirements_to_candidates_v2(
    *,
    req_bundle: BehavioralRequirementBundle,
    gsel_bundle: GselV2GroundingBundle,
    canonical_registry: Dict[str, Any],
    alias_maps: Dict[str, Any],
    attrs: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """P26 + P35 + P36: Telemetry-aware and registry-granularity-aware requirement-to-candidate mapping."""
    id_to_alias = dict(alias_maps.get("candidate_id_to_alias") or {})
    attr_by_canon = {a["canonical_predicate_identity"]: a for a in attrs}
    cands = list(canonical_registry.get("canonical_candidates") or [])
    closure = analyze_task03i_c_constraint_closure(
        ticket={
            "case_id": "brgdg_map",
            "title": "",
            "description": req_bundle.original_incident_objective,
            "logsource_category": req_bundle.logsource_category,
        },
        gsel_bundle=gsel_bundle,
        alias_maps={"candidate_id_to_alias": id_to_alias},
    )
    obs_feasible_map = {
        og["observation_id"]: bool(og["requirement_closure_feasible"])
        for og in closure["observation_reports"]
    }

    mappings: List[Dict[str, Any]] = []
    for req in req_bundle.requirements:
        span_low = req.source_text_span.lower().strip("\\")
        matched_cands: List[Dict[str, Any]] = []
        parent_only_cands: List[Dict[str, Any]] = []
        lex_only_cands: List[str] = []

        for cc in cands:
            rep_id = str(cc.get("representative_candidate_id") or "")
            alias = id_to_alias.get(rep_id, "")
            fld = str(cc.get("field") or "").lower()
            op = str(cc.get("operator") or "").lower()
            val_low = str(cc.get("value") or "").lower()
            obs_ref = str(cc.get("observed_source_ref") or "")
            obs_refs_all = set(str(x) for x in (cc.get("supporting_observation_ids") or [obs_ref]) if x)
            canon_id = f"{req_bundle.logsource_category}:{cc.get('field')}:{cc.get('operator')}:{val_low}"
            attr_cls = (attr_by_canon.get(canon_id) or {}).get("attribution_class", "FLAT_ONLY")

            lex_sub = bool(span_low and (span_low in val_low or val_low.strip("\\") in span_low))
            if lex_sub and alias:
                lex_only_cands.append(alias)

            if req.expected_telemetry_semantics == "UNMATCHED_INCIDENT_CLAUSE":
                continue

            role_ok = _role_field_compatible(req.role, fld, op, req_bundle.logsource_category)
            obs_ok = (not req.observed_evidence_refs) or bool(set(req.observed_evidence_refs) & obs_refs_all)
            if not (role_ok and obs_ok and alias):
                continue

            token_match = _token_boundary_in_text(span_low, val_low) or val_low.strip("\\") == span_low
            cand_entry = {
                "alias": alias,
                "representative_candidate_id": rep_id,
                "field": cc.get("field"),
                "operator": cc.get("operator"),
                "value": cc.get("value"),
                "observed_source_ref": obs_ref,
                "supporting_observation_ids": sorted(obs_refs_all),
                "observation_local_feasible": obs_feasible_map.get(obs_ref, False),
                "reference_knowledge_id": cc.get("reference_knowledge_id"),
                "attribution_class": attr_cls,
            }
            if token_match:
                matched_cands.append(cand_entry)
            elif _is_registry_parent_of(val_low, req.source_text_span):
                # P35: Record parent-path candidate separately; NEVER treat as exact leaf match
                parent_only_cands.append(cand_entry)

        if req.expected_telemetry_semantics == "MULTI_EVENT_OR_STATISTICAL_OUTSIDE_SINGLE_EVENT_SIGMA":
            sup_cls = "UNSUPPORTED_DETECTION_SEMANTICS"
        elif req.expected_telemetry_semantics == "UNMATCHED_INCIDENT_CLAUSE":
            sup_cls = "INSUFFICIENT_EVIDENCE"
        elif not req.observed_evidence_refs:
            sup_cls = "INSUFFICIENT_EVIDENCE"
        elif matched_cands:
            sup_cls = "SUPPORTED" if any(m["observation_local_feasible"] for m in matched_cands) else "PARTIALLY_SUPPORTED"
        elif parent_only_cands:
            sup_cls = "PARTIALLY_SUPPORTED"
        elif lex_only_cands:
            sup_cls = "AMBIGUOUS"
        else:
            sup_cls = "MISSING_CANDIDATE"

        mappings.append(
            {
                "requirement_id": req.requirement_id,
                "role": req.role,
                "modality": req.modality,
                "source_text_span": req.source_text_span,
                "support_classification": sup_cls,
                "semantic_coverage_verified": sup_cls == "SUPPORTED",
                "lexical_overlap_diagnostic": sorted(set(lex_only_cands)),
                "matched_candidates": matched_cands,
                "parent_path_only_candidates": parent_only_cands,
                "graph_attribution_classes": sorted({m["attribution_class"] for m in matched_cands}),
            }
        )

    return {
        "module_version": TASK03J_E_VERSION,
        "mappings": mappings,
        "supported_count": sum(1 for m in mappings if m["support_classification"] == "SUPPORTED"),
        "ambiguous_count": sum(1 for m in mappings if m["support_classification"] == "AMBIGUOUS"),
        "total_requirements": len(mappings),
        "constraint_closure": closure,
    }


def build_task03j_e_selection_payload(
    *,
    ticket: Dict[str, Any],
    fus: Dict[str, Any],
    gsel_bundle: GselV2GroundingBundle,
    canonical_registry: Dict[str, Any],
    feasibility_summary: Dict[str, Any],
    req_bundle: BehavioralRequirementBundle,
    req_mapping: Dict[str, Any],
) -> Dict[str, Any]:
    """P33/P35/P36: Build Task 03J-E hybrid selection payload with explicit reference alias map."""
    base = build_task03i_c_selection_payload(
        ticket=ticket,
        fus=fus,
        gsel_bundle=gsel_bundle,
        canonical_registry=canonical_registry,
        feasibility_summary=feasibility_summary,
    )
    payload = dict(base["payload"])
    alias_maps = dict(base["alias_maps"])

    # P33: Explicit frozen request-local reference alias map (R01 -> canonical evidence_id)
    # Note: base payload from task03f omits evidence_id in reference_guidance; recover it from fus["reference_guidance"]
    fus_refs = list(fus.get("reference_guidance") or [])
    ref_alias_to_id: Dict[str, str] = {}
    ref_id_to_alias: Dict[str, str] = {}
    ref_rank_to_id: Dict[str, str] = {}
    rank_counts: Dict[str, int] = {}
    annotated_refs: List[Dict[str, Any]] = []
    for idx, ref_item in enumerate(list(payload.get("reference_guidance") or []), start=1):
        rcopy = dict(ref_item)
        src_ref = fus_refs[idx - 1] if (idx - 1) < len(fus_refs) else {}
        ev_id = str(rcopy.get("evidence_id") or src_ref.get("evidence_id") or "")
        ralias = f"R{idx:02d}"
        rcopy["reference_alias"] = ralias
        if ev_id:
            rcopy["evidence_id"] = ev_id
            ref_alias_to_id[ralias] = ev_id
            ref_id_to_alias[ev_id] = ralias
            if rcopy.get("rank") is not None:
                rk = str(rcopy.get("rank"))
                rank_counts[rk] = rank_counts.get(rk, 0) + 1
                ref_rank_to_id[rk] = ev_id
        annotated_refs.append(rcopy)
    # Keep only strictly unambiguous rank -> evidence_id mappings
    unambiguous_rank_to_id = {rk: eid for rk, eid in ref_rank_to_id.items() if rank_counts.get(rk, 0) == 1}

    payload["reference_guidance"] = annotated_refs
    alias_maps["reference_alias_to_id"] = ref_alias_to_id
    alias_maps["reference_id_to_alias"] = ref_id_to_alias
    alias_maps["reference_rank_to_id"] = unambiguous_rank_to_id

    payload["methodology_version"] = TASK03J_E_VERSION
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
    payload["response_contract_version"] = TASK03J_E_VERSION
    payload["joint_analysis_instruction"] = (
        "In one structured response: (1) identify core behavioral requirements from the original incident objective "
        "with exact spans, observation refs, and reference_ids using reference_alias (R01, R02, ...) or canonical evidence_id, "
        "(2) map requirements strictly to authorized canonical aliases (or [] ONLY if listed in unsupported_or_unresolved_requirements), "
        "(3) select observation-local compatible predicate_groups, (4) declare global_required_claims, "
        "branch_local_required_claims ({alias, branch_index}), and alternative_claim_groups only when explicitly justified, "
        "and (5) explicitly declare unsupported_or_unresolved_requirements and reduced_scope_explicit=true if narrower or parent-path only."
    )
    return {
        "payload": payload,
        "alias_maps": alias_maps,
        "constraint_closure": base["constraint_closure"],
    }


def _resolve_reference_id(
    raw_ref: str,
    *,
    auth_ref_ids: Set[str],
    ref_alias_to_id: Dict[str, str],
    ref_rank_to_id: Dict[str, str],
    allow_unambiguous_rank_refs: bool,
) -> Optional[str]:
    """P33: Resolve Rxx alias, canonical evidence_id, or (in offline legacy mode only) unambiguous rank."""
    if raw_ref in auth_ref_ids:
        return raw_ref
    if raw_ref in ref_alias_to_id:
        return ref_alias_to_id[raw_ref]
    if allow_unambiguous_rank_refs and raw_ref in ref_rank_to_id:
        return ref_rank_to_id[raw_ref]
    return None


def _build_alias_to_selection_map(
    *,
    selected_aliases: List[str],
    sel_conds: List[Dict[str, Any]],
    cand_by_id: Dict[str, Any],
    alias_to_cid: Dict[str, str],
) -> Tuple[Dict[str, str], List[str]]:
    """P32: Observation- and candidate-provenance-aware alias -> selection_id mapping."""
    alias_to_sel: Dict[str, str] = {}
    ambiguity_errors: List[str] = []

    for al in alias_to_cid:
        cid = alias_to_cid[al]
        h = cand_by_id.get(cid)
        if not h:
            continue
        h_obs = str(getattr(h, "observed_source_ref", "") or "")
        h_fld = str(h.field or "")
        h_op = str(h.operator or "")
        h_val = str(h.value or "").lower()

        # 1. Exact candidate_id / selection_id match if materialized metadata preserves it
        exact_cid = [
            str(sc.get("selection_id") or "")
            for sc in sel_conds
            if str(sc.get("candidate_id") or sc.get("selection_id") or "") == cid
        ]
        if len(exact_cid) == 1:
            alias_to_sel[al] = exact_cid[0]
            continue

        # 2. Predicate + observation provenance match
        matches: List[str] = []
        for sc in sel_conds:
            sc_sid = str(sc.get("selection_id") or "")
            if (
                str(sc.get("field") or "") == h_fld
                and str(sc.get("operator") or "") == h_op
                and str(sc.get("value") or "").lower() == h_val
            ):
                sc_obs = set(str(x) for x in (sc.get("source_observation_ids") or []) if x)
                if not h_obs or not sc_obs or h_obs in sc_obs:
                    matches.append(sc_sid)

        if len(matches) == 1:
            alias_to_sel[al] = matches[0]
        elif len(matches) > 1 and al in selected_aliases:
            ambiguity_errors.append(f"AMBIGUOUS_SELECTION_MAPPING:{al}:{matches}")

    return alias_to_sel, ambiguity_errors


def verify_task03j_e_behavioral_completeness(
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
    observed_facts: Optional[List[Dict[str, Any]]] = None,
    reference_guidance: Optional[List[Dict[str, Any]]] = None,
    allow_unambiguous_rank_refs: bool = False,
) -> Dict[str, Any]:
    """P32-P37: Independent post-materialization, post-C0 behavioral completeness & scope verifier."""
    if not spec_dict:
        return {
            "verifier_version": TASK03J_E_VERSION,
            "c0_accepted": False,
            "verified_structural_coverage": False,
            "verified_evidence_support": False,
            "original_incident_coverage": "INCOMPLETE",
            "generated_objective_consistency": "NOT_EVALUATED",
            "behavioral_status": "BEHAVIORAL_COVERAGE_PENDING_REVIEW",
            "semantic_acceptance_status": "SEMANTIC_ACCEPTANCE_PENDING_RESEARCHER",
            "satisfied_alternative_group_ids": [],
            "covered_requirement_ids": [],
            "unresolved_model_requirement_ids": [],
            "resolved_reference_ids": [],
            "violations": ["NO_MATERIALIZED_SPEC"],
            "scope_diagnostics": ["NO_RULE_MATERIALIZED"],
        }

    # 1. Preserve independent C0 without weakening
    c0_res = verify_task03g_c0(ticket=ticket, spec_dict=spec_dict, gsel_bundle=gsel_bundle)
    if not c0_res.get("c0_accepted"):
        return {
            "verifier_version": TASK03J_E_VERSION,
            "c0_accepted": False,
            "verified_structural_coverage": False,
            "verified_evidence_support": False,
            "original_incident_coverage": "INCOMPLETE",
            "generated_objective_consistency": "NOT_EVALUATED",
            "behavioral_status": "BEHAVIORAL_COVERAGE_PENDING_REVIEW",
            "semantic_acceptance_status": "SEMANTIC_ACCEPTANCE_PENDING_RESEARCHER",
            "satisfied_alternative_group_ids": [],
            "covered_requirement_ids": [],
            "unresolved_model_requirement_ids": [],
            "resolved_reference_ids": [],
            "violations": [f"C0_REJECTED:{c0_res.get('c0_violations')}"],
            "scope_diagnostics": ["C0_GROUNDING_FAILED"],
        }

    # 2. Candidate & graph alias authorization
    auth_aliases = set((alias_maps.get("candidate_alias_to_id") or {}).keys())
    if not selected_aliases:
        return {
            "verifier_version": TASK03J_E_VERSION,
            "c0_accepted": True,
            "verified_structural_coverage": False,
            "verified_evidence_support": False,
            "original_incident_coverage": "INCOMPLETE",
            "generated_objective_consistency": "NOT_EVALUATED",
            "behavioral_status": "BEHAVIORAL_COVERAGE_PENDING_REVIEW",
            "semantic_acceptance_status": "SEMANTIC_ACCEPTANCE_PENDING_RESEARCHER",
            "satisfied_alternative_group_ids": [],
            "covered_requirement_ids": [],
            "unresolved_model_requirement_ids": [],
            "resolved_reference_ids": [],
            "violations": ["EMPTY_SELECTED_ALIASES"],
            "scope_diagnostics": ["NO_SELECTED_ALIASES"],
        }
    unauth = [a for a in selected_aliases if a not in auth_aliases]
    if unauth:
        return {
            "verifier_version": TASK03J_E_VERSION,
            "c0_accepted": True,
            "verified_structural_coverage": False,
            "verified_evidence_support": False,
            "original_incident_coverage": "INCOMPLETE",
            "generated_objective_consistency": "NOT_EVALUATED",
            "behavioral_status": "BEHAVIORAL_COVERAGE_PENDING_REVIEW",
            "semantic_acceptance_status": "SEMANTIC_ACCEPTANCE_PENDING_RESEARCHER",
            "satisfied_alternative_group_ids": [],
            "covered_requirement_ids": [],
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

    # 3. P32: Observation- and candidate-provenance-aware selection_id mapping
    sel_conds = list(spec_dict.get("selection_conditions") or [])
    cond_str = str(spec_dict.get("condition") or "")
    dnf_branches = _ast_to_dnf(parse_condition(cond_str)) if cond_str else []

    cand_by_id = {h.candidate_id: h for h in gsel_bundle.behavioral_hypotheses}
    alias_to_cid = dict(alias_maps.get("candidate_alias_to_id") or {})
    alias_to_sel, ambig_errs = _build_alias_to_selection_map(
        selected_aliases=selected_aliases,
        sel_conds=sel_conds,
        cand_by_id=cand_by_id,
        alias_to_cid=alias_to_cid,
    )
    violations.extend(ambig_errs)

    if any(a not in alias_to_sel for a in selected_aliases):
        violations.append("EXTRANEOUS_OR_UNMATERIALIZED_SELECTED_ALIASES")
    selected_sels = {alias_to_sel[a] for a in selected_aliases if a in alias_to_sel}
    compiled_sels = {str(sc.get("selection_id") or "") for sc in sel_conds}
    if selected_sels != compiled_sels:
        violations.append("SELECTED_MATERIALIZED_PREDICATE_MISMATCH")

    # 3b. P33: Validate model-identified requirements & reference identities
    ticket_text_low = f"{ticket.get('title') or ''} {ticket.get('description') or ''}".lower()
    obs_list = observed_facts if observed_facts is not None else gsel_bundle.observed_facts
    ref_list = reference_guidance if reference_guidance is not None else gsel_bundle.reference_guidance
    auth_obs_ids = {str(o.get("evidence_id") or "") for o in obs_list}
    auth_ref_ids = {str(r.get("evidence_id") or "") for r in ref_list}
    ref_alias_to_id = dict(alias_maps.get("reference_alias_to_id") or {})
    ref_rank_to_id = dict(alias_maps.get("reference_rank_to_id") or {})
    if not ref_rank_to_id and ref_list:
        rk_counts: Dict[str, int] = {}
        rk_tmp: Dict[str, str] = {}
        for r in ref_list:
            if r.get("rank") is not None and r.get("evidence_id"):
                rk = str(r.get("rank"))
                rk_counts[rk] = rk_counts.get(rk, 0) + 1
                rk_tmp[rk] = str(r.get("evidence_id"))
        ref_rank_to_id = {rk: eid for rk, eid in rk_tmp.items() if rk_counts.get(rk, 0) == 1}

    model_req_by_id: Dict[str, Dict[str, Any]] = {}
    unresolved_model_req_ids: List[str] = []
    resolved_ref_ids_all: Set[str] = set()

    for ir in (identified_requirements or []):
        ird = ir.model_dump() if hasattr(ir, "model_dump") else dict(ir)
        rid = str(ird.get("requirement_id") or "")
        span = str(ird.get("source_span") or "").strip()
        obs_refs = [str(x) for x in (ird.get("observed_refs") or [])]
        ref_ids = [str(x) for x in (ird.get("reference_ids") or [])]
        if not span or span.lower() not in ticket_text_low:
            violations.append(f"INVALID_MODEL_REQUIREMENT_SOURCE_SPAN:{rid}")
            continue
        if any(oid not in auth_obs_ids for oid in obs_refs):
            violations.append(f"INVALID_MODEL_OBSERVATION_ID:{rid}")
            continue
        bad_refs: List[str] = []
        for rfid in ref_ids:
            resolved_rf = _resolve_reference_id(
                rfid,
                auth_ref_ids=auth_ref_ids,
                ref_alias_to_id=ref_alias_to_id,
                ref_rank_to_id=ref_rank_to_id,
                allow_unambiguous_rank_refs=allow_unambiguous_rank_refs,
            )
            if not resolved_rf:
                bad_refs.append(rfid)
            else:
                resolved_ref_ids_all.add(resolved_rf)
        if bad_refs:
            violations.append(f"INVALID_MODEL_REFERENCE_ID:{rid}")
            continue
        model_req_by_id[rid] = ird

    # Independently evaluate model requirement-to-candidate mappings (P34 + P36)
    unsup_set = set(str(x) for x in (declared_unsupported_reqs or []))
    model_mapped_allowed: Dict[str, Set[str]] = {}
    for mp_item in (requirement_to_candidate_mappings or []):
        mpd = mp_item.model_dump() if hasattr(mp_item, "model_dump") else dict(mp_item)
        rid = str(mpd.get("requirement_id") or "")
        c_als = [str(x) for x in (mpd.get("candidate_aliases") or [])]
        if rid not in model_req_by_id and rid not in {r.requirement_id for r in req_bundle.requirements}:
            violations.append(f"INVALID_MODEL_MAPPING_REQUIREMENT_ID:{rid}")
            continue
        if any(a not in auth_aliases for a in c_als):
            violations.append(f"UNAUTHORIZED_MODEL_MAPPING_ALIAS:{rid}:{c_als}")
            continue
        if not c_als and rid not in unsup_set:
            violations.append(f"EMPTY_MODEL_MAPPING_WITHOUT_UNSUPPORTED_DECLARATION:{rid}")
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

    # 6. Validate LLM-declared alternative_claim_groups
    for ag in declared_alternative_groups:
        agd = ag.model_dump() if hasattr(ag, "model_dump") else dict(ag)
        m_als = list(agd.get("member_aliases") or [])
        if len(m_als) < 2:
            violations.append(f"INVALID_ALTERNATIVE_GROUP_SIZE:{agd.get('group_id')}")
            continue
        if any(a not in selected_aliases or a not in alias_to_sel for a in m_als):
            violations.append(f"UNGROUNDED_ALTERNATIVE_GROUP_ALIAS:{agd.get('group_id')}")
            continue
        m_sels = {alias_to_sel[a] for a in m_als}
        if not any(set(br) & m_sels for br in dnf_branches):
            violations.append(f"ALTERNATIVE_GROUP_UNUSED_IN_DNF:{agd.get('group_id')}")

    # 7. P34: Validate ALL aliases in LLM-declared requirement_coverage_claims
    valid_req_ids = {r.requirement_id for r in req_bundle.requirements} | set(model_req_by_id.keys())
    map_by_rid = {m["requirement_id"]: m for m in req_mapping["mappings"]}
    for rc in (declared_requirement_coverage_claims or []):
        rcd = rc.model_dump() if hasattr(rc, "model_dump") else dict(rc)
        rid = str(rcd.get("requirement_id") or "")
        c_als = list(rcd.get("candidate_aliases") or [])
        if rid not in valid_req_ids:
            violations.append(f"INVALID_REQUIREMENT_COVERAGE_ID:{rid}")
            continue
        if not c_als:
            # P34: Empty candidate_aliases is structurally valid ONLY when rid is explicitly declared unsupported/unresolved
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

    # 7b. Validate declared_unsupported_reqs identities
    for urid in declared_unsupported_reqs:
        if urid not in valid_req_ids:
            violations.append(f"INVALID_UNSUPPORTED_REQUIREMENT_ID:{urid}")

    # 8. P37: Generated objective consistency with context-aware tokenization
    obj_audit = audit_objective_predicate_consistency_v2(
        detection_objective=generated_objective,
        selection_conditions=sel_conds,
        condition=cond_str,
        structured_claims=None,
    )
    gen_obj_consistent = not (obj_audit.get("unsupported_required_claims") or obj_audit.get("partial_branch_claims"))
    if not gen_obj_consistent:
        violations.append(
            f"OBJECTIVE_OVERCLAIM:{obj_audit.get('unsupported_required_claims') or obj_audit.get('partial_branch_claims')}"
        )
        scope_diags.append("OBJECTIVE_CLAIMS_UNSELECTED_OR_PARTIAL_FLAG")

    # 9. P34 + P35: Deterministic behavioral requirements coverage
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
                # P35: Parent-path-only registry candidate covers coarser scope ONLY if reduced_scope_explicit=True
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
                scope_diags.append(f"BRANCH_LOCAL_REQUIREMENT_UNCOVERED:{req.requirement_id}:{req.source_text_span}")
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
        if str(ird.get("modality") or "") == "GLOBAL_REQUIRED":
            m_als = model_mapped_allowed.get(ir_id, set())
            m_sels = {alias_to_sel[a] for a in m_als if a in alias_to_sel}
            if not m_sels or not dnf_branches or any(not (set(br) & m_sels) for br in dnf_branches):
                missing_mandatory_reqs.append(ir_id)
                violations.append(f"MISSING_MODEL_GLOBAL_REQUIREMENT:{ir_id}")

    has_unresolved = (
        bool(req_bundle.unmatched_clauses)
        or any(r.modality == "UNRESOLVED" for r in req_bundle.requirements)
        or bool(declared_unsupported_reqs)
        or bool(unresolved_model_req_ids)
        or bool(parent_path_only_reqs)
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
        and all(not r.observed_evidence_refs or r.requirement_id in covered_reqs for r in req_bundle.requirements if r.modality == "GLOBAL_REQUIRED")
    )

    if not verified_struct:
        beh_status = "BEHAVIORAL_COVERAGE_PENDING_REVIEW"
    elif orig_cov == "EXTRACTED_HINTS_STRUCTURALLY_COVERED":
        beh_status = "BEHAVIORAL_COVERAGE_VERIFIED_COMPLETE"
    else:
        beh_status = "BEHAVIORAL_COVERAGE_VERIFIED_REDUCED_SCOPE"

    return {
        "verifier_version": TASK03J_E_VERSION,
        "c0_accepted": True,
        "verified_structural_coverage": verified_struct,
        "verified_evidence_support": verified_ev,
        "original_incident_coverage": orig_cov,
        "generated_objective_consistency": "CONSISTENT" if gen_obj_consistent else "OVERCLAIM_DETECTED",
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


def assess_task03j_e_feasibility(
    *,
    ticket: Dict[str, Any],
    gsel_bundle: GselV2GroundingBundle,
    canonical_registry: Dict[str, Any],
    alias_maps: Dict[str, Any],
    req_bundle: BehavioralRequirementBundle,
    req_mapping: Dict[str, Any],
) -> Dict[str, Any]:
    """Run Task 03J-E feasibility gate (including reduced-scope parent-path registry support)."""
    closure = analyze_task03i_c_constraint_closure(
        ticket=ticket,
        gsel_bundle=gsel_bundle,
        alias_maps=alias_maps,
    )
    map_by_rid = {m["requirement_id"]: m for m in req_mapping["mappings"]}

    feasible_branches: List[Dict[str, Any]] = []
    for og in closure["observation_reports"]:
        if not og["requirement_closure_feasible"]:
            continue
        obs_id = og["observation_id"]
        obs_cands = {c.get("alias") for c in (og.get("candidates") or []) if c.get("alias")}
        all_global_ok = True
        for req in req_bundle.requirements:
            if req.modality == "GLOBAL_REQUIRED":
                mp = map_by_rid.get(req.requirement_id) or {}
                m_als = {mc["alias"] for mc in (mp.get("matched_candidates") or [])}
                p_als = {mc["alias"] for mc in (mp.get("parent_path_only_candidates") or [])}
                if not ((m_als | p_als) & obs_cands):
                    all_global_ok = False
                    break
        if all_global_ok:
            feasible_branches.append({"observation_id": obs_id, "candidate_aliases": sorted(obs_cands)})

    deterministic_feasible = len(feasible_branches) > 0 and bool(closure.get("structural_feasibility")) and bool(closure.get("complete_c0_feasibility"))
    if deterministic_feasible:
        fst = "FEASIBLE"
    elif any(m["support_classification"] == "UNSUPPORTED_DETECTION_SEMANTICS" for m in req_mapping["mappings"]):
        fst = "UNSUPPORTED_DETECTION_SEMANTICS"
    elif any(m["support_classification"] == "INSUFFICIENT_EVIDENCE" for m in req_mapping["mappings"]):
        fst = "INSUFFICIENT_EVIDENCE"
    else:
        fst = "NO_SUPPORTED_CANDIDATE_MAPPING"

    return {
        "methodology_version": TASK03J_E_VERSION,
        "case_id": str(ticket.get("case_id") or ""),
        "feasibility_status": fst,
        "deterministic_feasible": deterministic_feasible,
        "feasible_observation_branches": feasible_branches,
        "constraint_closure": closure,
    }
