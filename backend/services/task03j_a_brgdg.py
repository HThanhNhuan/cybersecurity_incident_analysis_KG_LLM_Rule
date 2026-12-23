"""Task 03J-A Final Corrective Patch: Behavioral Requirement-Guided Detection Generation (BRG-DG).

Isolated methodology module (`task03j_a_brgdg_v2`) with:
- P25: Typed behavioral requirement hints + unmatched clause retention + extraction completeness uncertainty
- P26: Token/role/provenance-grounded requirement-to-candidate mapping (no substring semantic claims)
- P27: Hybrid joint LLM requirement analysis + predicate selection contract (zero GT/witness leakage)
- P28-P29: Full independent behavioral completeness & scope verifier (post-materialization, post-C0)
- P30: Separated candidate availability, structural mapping, verified requirement support & representative origin
- P31: Actual bounded observation-local joint feasibility search

Zero LLM inference. Zero modifications to frozen historical modules or artifacts.
"""

from __future__ import annotations

import re
from itertools import combinations, product
from typing import Any, Dict, List, Literal, Optional, Set, Tuple

from pydantic import BaseModel, Field

from backend.detection_spec.gsel_v2 import GselV2GroundingBundle, materialize_gsel_v2_candidates
from backend.detection_spec.task01_semantic_refinement import audit_objective_predicate_consistency
from backend.detection_spec.typed_predicate_grounding_c0_v2 import _ast_to_dnf
from backend.rule_execution.predicate_evaluator import parse_condition
from backend.services.task03g_evaluator import verify_task03g_c0
from backend.services.task03i_c_methodology import (
    _is_argument_token_in_commandline,
    analyze_task03i_c_constraint_closure,
    build_task03i_c_selection_payload,
)

TASK03J_A_VERSION = "task03j_a_brgdg_v2"

BehavioralRole = Literal["ACTOR", "ACTION", "TARGET", "CONTEXT", "TELEMETRY_CONSTRAINT"]
RequirementModality = Literal[
    "GLOBAL_REQUIRED",
    "BRANCH_LOCAL_REQUIRED",
    "ALTERNATIVE_GROUP_MEMBER",
    "OPTIONAL",
    "UNRESOLVED",
]
UncertaintyStatus = Literal["EXPLICIT", "INFERRED", "UNCERTAIN"]
SupportClass = Literal[
    "SUPPORTED",
    "PARTIALLY_SUPPORTED",
    "AMBIGUOUS",
    "MISSING_CANDIDATE",
    "UNSUPPORTED_TELEMETRY",
    "UNSUPPORTED_DETECTION_SEMANTICS",
    "INSUFFICIENT_EVIDENCE",
]

_EXE_RE = re.compile(r"\b([A-Za-z0-9_.-]+\.exe)\b", re.IGNORECASE)
_CLI_FLAG_RE = re.compile(r"(?:^|[\s\"'(])([/-][A-Za-z][A-Za-z0-9_-]{0,19})(?=$|[\s\"',;.)])")
_EXT_OR_PATH_RE = re.compile(
    r"(?:\\Start Menu\\Programs\\Startup\\|\\Temp\\|HKLM\\[^\s,;]+|HKCU\\[^\s,;]+|\.(?:dll|sct|hta|dmp|bat|vbs|ps1|lnk|reg)\b)",
    re.IGNORECASE,
)
_TEMPORAL_STAT_RE = re.compile(
    r"\b(?:entropy|periodic|beacon(?:ing)?|interval|frequency|threshold|time[- ]window|across multiple|sequence of|per minute|ratio)\b",
    re.IGNORECASE,
)
_DISJUNCTIVE_RE = re.compile(r"\b(?:or|alternatively|either)\b", re.IGNORECASE)
_CLAUSE_SPLIT_RE = re.compile(r"(?:\.(?=\s|$)|[;\n])+|,\s+(?:and|while|then|using|with)\s+|\s+(?:that|which)\s+", re.IGNORECASE)
_CLAUSE_BOILERPLATE_RE = re.compile(
    r"^(?:detect|identify|monitor|alert on|suspicious|windows|activity|execution|behavior|event|process)\s*$",
    re.IGNORECASE,
)
_ACTION_KEYWORDS = (
    "download",
    "transfer",
    "decode",
    "encode",
    "bypass",
    "firewall",
    "shadowcopy",
    "delete",
    "dump",
    "startup",
    "persistence",
    "scheduled task",
    "run key",
)
_ACTOR_FIELDS = {"image", "parentimage"}
_TARGET_FIELDS = {"commandline", "targetfilename", "targetobject", "queryname", "destinationip"}
_ACTION_FIELDS = {"commandline"}


class BehavioralRequirement(BaseModel):
    requirement_id: str
    role: BehavioralRole
    source_text_span: str
    observed_evidence_refs: List[str] = Field(default_factory=list)
    expected_telemetry_semantics: str
    modality: RequirementModality
    uncertainty_status: UncertaintyStatus
    explanation_and_limitations: str
    alternative_group_id: Optional[str] = None


class AlternativeGroup(BaseModel):
    group_id: str
    semantic_intent: str
    member_requirement_ids: List[str]
    justification: str


class BehavioralRequirementBundle(BaseModel):
    schema_version: str = TASK03J_A_VERSION
    logsource_category: str
    original_incident_objective: str
    extraction_completeness_status: Literal["DETERMINISTIC_HINTS_COMPLETE", "PARTIAL_OR_UNCERTAIN"]
    requirements: List[BehavioralRequirement] = Field(default_factory=list)
    alternative_groups: List[AlternativeGroup] = Field(default_factory=list)
    unmatched_clauses: List[str] = Field(default_factory=list)
    extraction_limitations: List[str] = Field(default_factory=list)


class IdentifiedRequirementItem(BaseModel):
    requirement_id: str
    role: BehavioralRole
    source_span: str
    observed_refs: List[str] = Field(default_factory=list)
    reference_ids: List[str] = Field(default_factory=list)
    modality: RequirementModality


class RequirementCandidateMappingItem(BaseModel):
    requirement_id: str
    candidate_aliases: List[str] = Field(default_factory=list)
    mapping_rationale: str = ""


class BranchLocalClaimItem(BaseModel):
    alias: str
    branch_index: int


class AlternativeClaimGroupItem(BaseModel):
    group_id: str
    member_aliases: List[str] = Field(default_factory=list)
    branch_indices: List[int] = Field(default_factory=list)
    justification: str = ""


class RequirementCoverageClaimItem(BaseModel):
    requirement_id: str
    candidate_aliases: List[str] = Field(default_factory=list)


class EvidenceUtilizationItem(BaseModel):
    graph_evidence_aliases: List[str] = Field(default_factory=list)
    reference_utilization_summary: str = ""
    graph_evidence_used: bool = False


class BrgdgSelectionDecision(BaseModel):
    abstain: bool = False
    identified_requirements: List[IdentifiedRequirementItem] = Field(default_factory=list)
    requirement_to_candidate_mappings: List[RequirementCandidateMappingItem] = Field(default_factory=list)
    selected_aliases: List[str] = Field(default_factory=list)
    predicate_groups: List[List[str]] = Field(default_factory=list)
    global_required_claims: List[str] = Field(default_factory=list)
    branch_local_required_claims: List[BranchLocalClaimItem] = Field(default_factory=list)
    alternative_claim_groups: List[AlternativeClaimGroupItem] = Field(default_factory=list)
    requirement_coverage_claims: List[RequirementCoverageClaimItem] = Field(default_factory=list)
    unsupported_or_unresolved_requirements: List[str] = Field(default_factory=list)
    reduced_scope_explicit: bool = False
    detection_objective: str = ""
    evidence_utilization_and_graph_citations: EvidenceUtilizationItem = Field(default_factory=EvidenceUtilizationItem)
    abstention_or_partial_scope_reason: str = ""


BRGDG_REQUIRED_TOP_LEVEL_FIELDS: Tuple[str, ...] = (
    "abstain",
    "identified_requirements",
    "requirement_to_candidate_mappings",
    "selected_aliases",
    "predicate_groups",
    "global_required_claims",
    "branch_local_required_claims",
    "alternative_claim_groups",
    "requirement_coverage_claims",
    "unsupported_or_unresolved_requirements",
    "reduced_scope_explicit",
    "detection_objective",
    "evidence_utilization_and_graph_citations",
    "abstention_or_partial_scope_reason",
)

TASK03J_BRGDG_SYSTEM_PROMPT = """You are a precision cybersecurity detection-engineering agent operating under Behavioral Requirement-Guided Detection Generation (BRG-DG).
Respond strictly with a single JSON object matching the BrgdgSelectionDecision schema. Do NOT output markdown, prose outside JSON, or legacy field names.

REQUIRED TOP-LEVEL JSON FIELDS (ALL 14 MUST BE PRESENT):
- "abstain": boolean. Set true only when no grounded, incident-relevant single-event Sigma rule can be constructed from the authorized candidates.
- "identified_requirements": list of {"requirement_id", "role", "source_span", "observed_refs", "reference_ids", "modality"}. Roles: ACTOR, ACTION, TARGET, CONTEXT, TELEMETRY_CONSTRAINT. Modalities: GLOBAL_REQUIRED, BRANCH_LOCAL_REQUIRED, ALTERNATIVE_GROUP_MEMBER, OPTIONAL, UNRESOLVED. Use only exact spans from the incident ticket and authorized observation/reference IDs; do not fabricate missing evidence.
- "requirement_to_candidate_mappings": list of {"requirement_id", "candidate_aliases", "mapping_rationale"} mapping requirements strictly to authorized canonical aliases (Cxx).
- "selected_aliases": list of all authorized canonical candidate aliases (Cxx) used in predicate_groups. Must be empty if abstain=true, and must equal the union of aliases in predicate_groups if abstain=false.
- "predicate_groups": list of DNF conjunction branches (e.g. [["C01", "C02"], ["C01", "C03"]]), where each branch pairs compatible predicates within the SAME observation. Must be empty if abstain=true, and nonempty if abstain=false.
- "global_required_claims": list of Cxx aliases that must hold in every DNF branch.
- "branch_local_required_claims": list of {"alias", "branch_index"} for branch-specific claims.
- "alternative_claim_groups": list of {"group_id", "member_aliases", "branch_indices", "justification"} only when explicit disjunctive intent is supported.
- "requirement_coverage_claims": list of {"requirement_id", "candidate_aliases"} declaring which selected aliases satisfy which requirements.
- "unsupported_or_unresolved_requirements": list of requirement_id strings that cannot be grounded or represented in single-event Sigma grammar.
- "reduced_scope_explicit": boolean. Set true whenever the selected rule covers only a subset of the original incident requirements.
- "detection_objective": concise, non-empty string describing what the selected rule actually detects (required and non-empty when abstain=false; empty string allowed only when abstain=true).
- "evidence_utilization_and_graph_citations": {"graph_evidence_aliases": [Gxx...], "reference_utilization_summary": "...", "graph_evidence_used": boolean}. Cite only authorized Gxx aliases if actually used.
- "abstention_or_partial_scope_reason": non-empty explanation when abstain=true or reduced_scope_explicit=true; empty string otherwise."""


def build_brgdg_response_schema() -> Dict[str, Any]:
    """Return BrgdgSelectionDecision JSON Schema with explicit top-level required fields."""
    schema = BrgdgSelectionDecision.model_json_schema()
    schema["required"] = list(BRGDG_REQUIRED_TOP_LEVEL_FIELDS)
    return schema


def build_task03j_ollama_chat_payload(
    user_prompt: str,
    runtime_config: Dict[str, Any],
    schema_dict: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Isolated BRG-DG Ollama /api/chat payload builder matching BrgdgSelectionDecision."""
    fmt_schema = schema_dict if schema_dict is not None else build_brgdg_response_schema()
    return {
        "model": runtime_config["model"],
        "messages": [
            {"role": "system", "content": TASK03J_BRGDG_SYSTEM_PROMPT},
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


def _normalize_span(span: str) -> str:
    """Normalize trailing sentence punctuation on extracted spans without altering telemetry meaning."""
    s = span.strip()
    while len(s) > 1 and s[-1] in ".,;:!?)":
        # Preserve trailing backslash on directory paths; strip sentence punctuation only
        if s[-1] == "\\" or (s[-1] == "." and s.lower().endswith(".exe")):
            break
        s = s[:-1]
    return s.strip()


def _token_boundary_in_text(token: str, text_low: str) -> bool:
    """Avoid arbitrary substring matching: require token/path/flag boundary."""
    tl = token.lower().strip("\\")
    if not tl or not text_low:
        return False
    # For extensions like .dll, .bat, require end-of-token boundary
    if tl.startswith("."):
        return bool(re.search(rf"{re.escape(tl)}(?=$|[\s\"'\\/:,;)])", text_low))
    # For flags like -stage, /transfer, require boundary before and after
    if tl.startswith(("-", "/")):
        return bool(re.search(rf"(?:^|[\s\"'(]){re.escape(tl)}(?=$|[\s\"',;.)])", text_low))
    # For paths / executables / keywords, require non-alphanumeric boundaries
    return bool(re.search(rf"(?:^|[^a-z0-9_]){re.escape(tl)}(?=$|[^a-z0-9_])", text_low))


def _obs_entails_token(obs_facts: List[Dict[str, Any]], token: str) -> Tuple[List[str], Set[str], bool]:
    """Return (matching_obs_ids, matching_fields_lower, in_commandline_arg_pos) using token-boundary checks."""
    tl = token.lower().strip("\\")
    obs_ids: List[str] = []
    fields: Set[str] = set()
    in_arg = False
    for obs in obs_facts:
        ev_id = str(obs.get("evidence_id") or "")
        nfields = obs.get("normalized_fields") or {}
        matched_here = False
        for fld, val in nfields.items():
            v_low = str(val or "").lower()
            if _token_boundary_in_text(tl, v_low):
                matched_here = True
                fields.add(str(fld).lower())
                if str(fld).lower() == "commandline" and _is_argument_token_in_commandline(tl, v_low):
                    in_arg = True
        if matched_here and ev_id:
            obs_ids.append(ev_id)
    return obs_ids, fields, in_arg


def extract_behavioral_requirements(
    *,
    ticket: Dict[str, Any],
    fus: Dict[str, Any],
) -> BehavioralRequirementBundle:
    """P25: Extract deterministic behavioral requirement hints + unmatched-clause uncertainty."""
    title = str(ticket.get("title") or "").strip()
    desc = str(ticket.get("description") or "").strip()
    combined_text = f"{title}. {desc}".strip()
    logcat = str(ticket.get("logsource_category") or "unknown")
    obs_facts = list(fus.get("observed_facts") or [])

    reqs: List[BehavioralRequirement] = []
    alt_groups: List[AlternativeGroup] = []
    unmatched_clauses: List[str] = []
    limitations: List[str] = []
    seen_spans: Set[str] = set()
    req_idx = 0

    def next_id() -> str:
        nonlocal req_idx
        req_idx += 1
        return f"REQ_{req_idx:02d}"

    # 1. Temporal/statistical/cross-event semantics unsupported by single-event Sigma grammar
    for m in _TEMPORAL_STAT_RE.finditer(combined_text):
        span = _normalize_span(m.group(0))
        if span.lower() in seen_spans:
            continue
        seen_spans.add(span.lower())
        reqs.append(
            BehavioralRequirement(
                requirement_id=next_id(),
                role="TELEMETRY_CONSTRAINT",
                source_text_span=span,
                observed_evidence_refs=[],
                expected_telemetry_semantics="TEMPORAL_STATISTICAL_OR_CROSS_EVENT_SEMANTICS",
                modality="UNRESOLVED",
                uncertainty_status="UNCERTAIN",
                explanation_and_limitations=(
                    f"Span '{span}' implies temporal, statistical, or cross-event semantics not representable "
                    "in single-event Sigma selection grammar."
                ),
            )
        )

    if logcat == "unknown" or not obs_facts:
        limitations.append("Missing logsource_category or zero authorized observed events.")
        if not reqs and combined_text:
            reqs.append(
                BehavioralRequirement(
                    requirement_id=next_id(),
                    role="TELEMETRY_CONSTRAINT",
                    source_text_span=combined_text[:120],
                    observed_evidence_refs=[],
                    expected_telemetry_semantics="INSUFFICIENT_OBSERVED_TELEMETRY",
                    modality="UNRESOLVED",
                    uncertainty_status="UNCERTAIN",
                    explanation_and_limitations="No authorized telemetry observations available to ground incident requirements.",
                )
            )
        return BehavioralRequirementBundle(
            logsource_category=logcat,
            original_incident_objective=desc or title,
            extraction_completeness_status="PARTIAL_OR_UNCERTAIN",
            requirements=reqs,
            alternative_groups=alt_groups,
            unmatched_clauses=[desc] if desc else [],
            extraction_limitations=limitations,
        )

    # 2. Extract executable indicators (.exe)
    exe_spans: List[str] = []
    for m in _EXE_RE.finditer(combined_text):
        sp = _normalize_span(m.group(1))
        if sp.lower() not in seen_spans:
            seen_spans.add(sp.lower())
            exe_spans.append(sp)

    actor_reqs: List[BehavioralRequirement] = []
    for sp in exe_spans:
        obs_ids, flds, in_arg = _obs_entails_token(obs_facts, sp)
        if "image" in flds and not in_arg:
            r = BehavioralRequirement(
                requirement_id=next_id(),
                role="ACTOR",
                source_text_span=sp,
                observed_evidence_refs=obs_ids,
                expected_telemetry_semantics=f"{logcat}:Image:endswith:\\{sp.lower()}",
                modality="GLOBAL_REQUIRED",
                uncertainty_status="EXPLICIT",
                explanation_and_limitations="Executable explicitly named in ticket and entailed in observed Image.",
            )
            actor_reqs.append(r)
            reqs.append(r)
        elif in_arg or "commandline" in flds:
            r = BehavioralRequirement(
                requirement_id=next_id(),
                role="TARGET",
                source_text_span=sp,
                observed_evidence_refs=obs_ids,
                expected_telemetry_semantics=f"{logcat}:CommandLine:contains:{sp.lower()}",
                modality="GLOBAL_REQUIRED",
                uncertainty_status="EXPLICIT",
                explanation_and_limitations="Executable appears in CommandLine argument position (target/payload, not Image actor).",
            )
            reqs.append(r)
        elif "parentimage" in flds:
            r = BehavioralRequirement(
                requirement_id=next_id(),
                role="CONTEXT",
                source_text_span=sp,
                observed_evidence_refs=obs_ids,
                expected_telemetry_semantics=f"{logcat}:ParentImage:endswith:\\{sp.lower()}",
                modality="OPTIONAL",
                uncertainty_status="INFERRED",
                explanation_and_limitations="Executable appears only in ParentImage; treated as optional execution context.",
            )
            reqs.append(r)
        else:
            r = BehavioralRequirement(
                requirement_id=next_id(),
                role="ACTOR",
                source_text_span=sp,
                observed_evidence_refs=[],
                expected_telemetry_semantics=f"{logcat}:Image_or_CommandLine:{sp.lower()}",
                modality="UNRESOLVED",
                uncertainty_status="UNCERTAIN",
                explanation_and_limitations=f"Executable '{sp}' mentioned in ticket but not entailed in authorized observations.",
            )
            reqs.append(r)

    if len(actor_reqs) > 1:
        obs_sets = [set(ar.observed_evidence_refs) for ar in actor_reqs]
        if any(obs_sets[i] != obs_sets[j] for i in range(len(obs_sets)) for j in range(i + 1, len(obs_sets))):
            for ar in actor_reqs:
                ar.modality = "BRANCH_LOCAL_REQUIRED"
                ar.explanation_and_limitations += " Multiple actors span distinct observations -> branch-local."

    # 3. Extract explicit CLI flags
    for m in _CLI_FLAG_RE.finditer(combined_text):
        sp = _normalize_span(m.group(1))
        if sp.lower() in seen_spans:
            continue
        seen_spans.add(sp.lower())
        obs_ids, flds, _ = _obs_entails_token(obs_facts, sp)
        reqs.append(
            BehavioralRequirement(
                requirement_id=next_id(),
                role="ACTION",
                source_text_span=sp,
                observed_evidence_refs=obs_ids,
                expected_telemetry_semantics=f"{logcat}:CommandLine:contains:{sp.lower()}",
                modality="GLOBAL_REQUIRED" if obs_ids else "UNRESOLVED",
                uncertainty_status="EXPLICIT" if obs_ids else "UNCERTAIN",
                explanation_and_limitations=(
                    "Explicit CLI switch/flag in ticket entailed in CommandLine."
                    if obs_ids
                    else f"CLI switch '{sp}' in ticket is not entailed in authorized observations."
                ),
            )
        )

    # 4. Extract target paths/extensions/registry keys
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

    # 5. Extract action keywords with token-boundary check in both ticket and observations
    low_text = combined_text.lower()
    for kw in _ACTION_KEYWORDS:
        if _token_boundary_in_text(kw, low_text) and kw not in seen_spans:
            obs_ids, flds, _ = _obs_entails_token(obs_facts, kw)
            if obs_ids:
                seen_spans.add(kw)
                reqs.append(
                    BehavioralRequirement(
                        requirement_id=next_id(),
                        role="ACTION",
                        source_text_span=kw,
                        observed_evidence_refs=obs_ids,
                        expected_telemetry_semantics=f"{logcat}:{'/'.join(sorted(flds))}:contains:{kw}",
                        modality="GLOBAL_REQUIRED",
                        uncertainty_status="EXPLICIT",
                        explanation_and_limitations="Action keyword present in ticket and entailed in authorized observation.",
                    )
                )

    # 6. Alternative groups ONLY when explicit disjunctive marker joins two same-role requirements in the same clause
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

    # 7. Preserve unmatched substantive clauses as UNRESOLVED rather than silently dropping them
    matched_spans_low = [r.source_text_span.lower() for r in reqs]
    for clause in raw_clauses:
        words = [w for w in re.findall(r"[A-Za-z0-9_.-]+", clause) if len(w) >= 3]
        if len(words) < 3 or _CLAUSE_BOILERPLATE_RE.match(clause):
            continue
        if not any(_token_boundary_in_text(sp, clause.lower()) for sp in matched_spans_low):
            unmatched_clauses.append(clause)
            reqs.append(
                BehavioralRequirement(
                    requirement_id=next_id(),
                    role="ACTION",
                    source_text_span=clause[:100],
                    observed_evidence_refs=[],
                    expected_telemetry_semantics="UNMATCHED_INCIDENT_CLAUSE",
                    modality="UNRESOLVED",
                    uncertainty_status="UNCERTAIN",
                    explanation_and_limitations="Substantive incident clause did not match deterministic telemetry hints; retained as UNRESOLVED.",
                )
            )

    # 8. Extraction completeness check: actor-only or unresolved requirements -> PARTIAL_OR_UNCERTAIN
    has_actor = any(r.role == "ACTOR" and r.modality != "UNRESOLVED" for r in reqs)
    has_action_or_target = any(r.role in ("ACTION", "TARGET") and r.modality != "UNRESOLVED" for r in reqs)
    has_unresolved = any(r.modality == "UNRESOLVED" for r in reqs)

    if not reqs:
        limitations.append("No deterministic behavioral hints extracted from ticket.")
    if has_actor and not has_action_or_target:
        limitations.append("Actor-only deterministic hints extracted; missing explicit ACTION or TARGET requirement.")
        reqs.append(
            BehavioralRequirement(
                requirement_id=next_id(),
                role="ACTION",
                source_text_span=desc[:100] if desc else title[:100],
                observed_evidence_refs=[],
                expected_telemetry_semantics="MISSING_ACTION_OR_TARGET_DIMENSION",
                modality="UNRESOLVED",
                uncertainty_status="UNCERTAIN",
                explanation_and_limitations="Actor-only hints extracted for multi-dimensional objective; action/target semantics unresolved.",
            )
        )
    has_unresolved = any(r.modality == "UNRESOLVED" for r in reqs)
    if unmatched_clauses:
        limitations.append(f"{len(unmatched_clauses)} substantive incident clause(s) unmatched by deterministic extractor.")

    comp_status: Literal["DETERMINISTIC_HINTS_COMPLETE", "PARTIAL_OR_UNCERTAIN"] = (
        "DETERMINISTIC_HINTS_COMPLETE"
        if (reqs and has_action_or_target and not has_unresolved and not unmatched_clauses)
        else "PARTIAL_OR_UNCERTAIN"
    )

    return BehavioralRequirementBundle(
        logsource_category=logcat,
        original_incident_objective=desc or title,
        extraction_completeness_status=comp_status,
        requirements=reqs,
        alternative_groups=alt_groups,
        unmatched_clauses=unmatched_clauses,
        extraction_limitations=limitations,
    )


def map_requirements_to_candidates(
    *,
    req_bundle: BehavioralRequirementBundle,
    gsel_bundle: GselV2GroundingBundle,
    canonical_registry: Dict[str, Any],
    alias_maps: Dict[str, Any],
    attrs: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """P26: Auditable requirement-to-candidate coverage mapping (separating lexical vs semantic support)."""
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
        lex_only_cands: List[str] = []

        for cc in cands:
            rep_id = str(cc.get("representative_candidate_id") or "")
            alias = id_to_alias.get(rep_id, "")
            fld = str(cc.get("field") or "").lower()
            op = str(cc.get("operator") or "").lower()
            val_low = str(cc.get("value") or "").lower()
            obs_ref = str(cc.get("observed_source_ref") or "")
            # Preserve all canonical deduplicated observation provenance if available
            obs_refs_all = set(str(x) for x in (cc.get("supporting_observation_ids") or [obs_ref]) if x)
            canon_id = f"{req_bundle.logsource_category}:{cc.get('field')}:{cc.get('operator')}:{val_low}"
            attr_cls = (attr_by_canon.get(canon_id) or {}).get("attribution_class", "FLAT_ONLY")

            lex_sub = bool(span_low and (span_low in val_low or val_low.strip("\\") in span_low))
            if lex_sub and alias:
                lex_only_cands.append(alias)

            if req.expected_telemetry_semantics == "UNMATCHED_INCIDENT_CLAUSE":
                continue

            # Token-boundary + operator/value semantic match (never substring-only)
            token_match = _token_boundary_in_text(span_low, val_low) or val_low.strip("\\") == span_low
            op_ok = op in ("endswith", "contains", "equals", "startswith")

            role_ok = False
            if req.role == "ACTOR":
                role_ok = fld == "image" and op in ("endswith", "equals")
            elif req.role == "TARGET":
                role_ok = fld in _TARGET_FIELDS
            elif req.role == "ACTION":
                role_ok = fld in _ACTION_FIELDS
            elif req.role == "CONTEXT":
                role_ok = fld == "parentimage" or fld in _TARGET_FIELDS

            obs_ok = (not req.observed_evidence_refs) or bool(set(req.observed_evidence_refs) & obs_refs_all)
            if token_match and op_ok and role_ok and obs_ok and alias:
                matched_cands.append({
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
                })

        if req.role == "TELEMETRY_CONSTRAINT":
            if "TEMPORAL_STATISTICAL" in req.expected_telemetry_semantics:
                sup_cls: SupportClass = "UNSUPPORTED_DETECTION_SEMANTICS"
            elif req_bundle.logsource_category == "unknown" or not gsel_bundle.observed_facts:
                sup_cls = "INSUFFICIENT_EVIDENCE"
            else:
                sup_cls = "UNSUPPORTED_TELEMETRY"
        elif req.modality == "UNRESOLVED" and not matched_cands:
            sup_cls = "INSUFFICIENT_EVIDENCE" if not req.observed_evidence_refs else "MISSING_CANDIDATE"
        elif not matched_cands:
            sup_cls = "MISSING_CANDIDATE"
        elif len({(m["field"], m["value"].lower()) for m in matched_cands}) > 1:
            sup_cls = "AMBIGUOUS"
        elif any(m["observation_local_feasible"] for m in matched_cands):
            sup_cls = "SUPPORTED"
        else:
            sup_cls = "PARTIALLY_SUPPORTED"

        mappings.append({
            "requirement_id": req.requirement_id,
            "role": req.role,
            "modality": req.modality,
            "source_text_span": req.source_text_span,
            "support_classification": sup_cls,
            "semantic_coverage_verified": sup_cls == "SUPPORTED",
            "lexical_overlap_diagnostic": sorted(set(lex_only_cands)),
            "matched_candidates": matched_cands,
            "graph_attribution_classes": sorted({m["attribution_class"] for m in matched_cands}),
        })

    return {
        "module_version": TASK03J_A_VERSION,
        "mappings": mappings,
        "supported_count": sum(1 for m in mappings if m["support_classification"] == "SUPPORTED"),
        "ambiguous_count": sum(1 for m in mappings if m["support_classification"] == "AMBIGUOUS"),
        "total_requirements": len(mappings),
    }


def build_task03j_a_selection_payload(
    *,
    ticket: Dict[str, Any],
    fus: Dict[str, Any],
    gsel_bundle: GselV2GroundingBundle,
    canonical_registry: Dict[str, Any],
    feasibility_summary: Dict[str, Any],
    req_bundle: BehavioralRequirementBundle,
    req_mapping: Dict[str, Any],
) -> Dict[str, Any]:
    """P27: Build hybrid joint LLM requirement analysis & predicate selection payload (zero GT/witnesses)."""
    base = build_task03i_c_selection_payload(
        ticket=ticket,
        fus=fus,
        gsel_bundle=gsel_bundle,
        canonical_registry=canonical_registry,
        feasibility_summary=feasibility_summary,
    )
    payload = dict(base["payload"])
    payload["methodology_version"] = TASK03J_A_VERSION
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
        }
        for m in req_mapping["mappings"]
    ]
    payload["response_contract_version"] = TASK03J_A_VERSION
    payload["joint_analysis_instruction"] = (
        "In one structured response: (1) identify core behavioral requirements from the original incident objective "
        "with exact spans and observation refs, (2) map requirements strictly to authorized canonical aliases, "
        "(3) select observation-local compatible predicate_groups, (4) declare global_required_claims, "
        "branch_local_required_claims ({alias, branch_index}), and alternative_claim_groups only when explicitly justified, "
        "and (5) explicitly declare unsupported_or_unresolved_requirements and reduced_scope_explicit=true if narrower."
    )
    return {
        "payload": payload,
        "alias_maps": base["alias_maps"],
        "constraint_closure": base["constraint_closure"],
    }


def verify_task03j_a_behavioral_completeness(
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
) -> Dict[str, Any]:
    """P28 & P29: Full independent post-materialization, post-C0 behavioral completeness & scope verifier."""
    if not spec_dict:
        return {
            "verifier_version": TASK03J_A_VERSION,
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
            "violations": ["NO_MATERIALIZED_SPEC"],
            "scope_diagnostics": ["NO_RULE_MATERIALIZED"],
        }

    # 1. Preserve independent C0 without weakening
    c0_res = verify_task03g_c0(ticket=ticket, spec_dict=spec_dict, gsel_bundle=gsel_bundle)
    if not c0_res.get("c0_accepted"):
        return {
            "verifier_version": TASK03J_A_VERSION,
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
            "violations": [f"C0_REJECTED:{c0_res.get('c0_violations')}"],
            "scope_diagnostics": ["C0_GROUNDING_FAILED"],
        }

    # 2. Check candidate & graph alias authorization (reject empty or extraneous selections)
    auth_aliases = set((alias_maps.get("candidate_alias_to_id") or {}).keys())
    if not selected_aliases:
        return {
            "verifier_version": TASK03J_A_VERSION,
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
            "violations": ["EMPTY_SELECTED_ALIASES"],
            "scope_diagnostics": ["NO_SELECTED_ALIASES"],
        }
    unauth = [a for a in selected_aliases if a not in auth_aliases]
    if unauth:
        return {
            "verifier_version": TASK03J_A_VERSION,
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
            "violations": [f"UNAUTHORIZED_ALIASES:{unauth}"],
            "scope_diagnostics": ["UNAUTHORIZED_ALIAS_DETECTED"],
        }

    auth_graph = set((alias_maps.get("graph_alias_to_item") or {}).keys())
    unauth_graph = [g for g in (cited_graph_aliases or []) if g not in auth_graph]
    violations: List[str] = []
    scope_diags: List[str] = []
    if unauth_graph:
        violations.append(f"UNAUTHORIZED_GRAPH_ALIASES:{unauth_graph}")

    # 3. Map compiled selection_conditions -> DNF branches & verify exact alias correspondence
    sel_conds = list(spec_dict.get("selection_conditions") or [])
    cond_str = str(spec_dict.get("condition") or "")
    dnf_branches = _ast_to_dnf(parse_condition(cond_str)) if cond_str else []

    cand_by_id = {h.candidate_id: h for h in gsel_bundle.behavioral_hypotheses}
    alias_to_cid = dict(alias_maps.get("candidate_alias_to_id") or {})
    sel_by_pred: Dict[Tuple[str, str, str], str] = {}
    for sc in sel_conds:
        sel_by_pred[(str(sc.get("field") or ""), str(sc.get("operator") or ""), str(sc.get("value") or "").lower())] = str(sc.get("selection_id") or "")

    alias_to_sel: Dict[str, str] = {}
    for al, cid in alias_to_cid.items():
        h = cand_by_id.get(cid)
        if h:
            sid = sel_by_pred.get((h.field, h.operator, h.value.lower()))
            if sid:
                alias_to_sel[al] = sid

    if any(a not in alias_to_sel for a in selected_aliases):
        violations.append("EXTRANEOUS_OR_UNMATERIALIZED_SELECTED_ALIASES")
    selected_sels = {alias_to_sel[a] for a in selected_aliases if a in alias_to_sel}
    compiled_sels = {str(sc.get("selection_id") or "") for sc in sel_conds}
    if selected_sels != compiled_sels:
        violations.append("SELECTED_MATERIALIZED_PREDICATE_MISMATCH")

    # 3b. Validate model-identified requirements & mappings
    ticket_text_low = f"{ticket.get('title') or ''} {ticket.get('description') or ''}".lower()
    auth_obs_ids = {str(o.get("evidence_id") or "") for o in (observed_facts if observed_facts is not None else gsel_bundle.observed_facts)}
    auth_ref_ids = {str(r.get("evidence_id") or "") for r in (reference_guidance if reference_guidance is not None else gsel_bundle.reference_guidance)}
    model_req_by_id: Dict[str, Dict[str, Any]] = {}
    unresolved_model_req_ids: List[str] = []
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
        if any(rfid not in auth_ref_ids for rfid in ref_ids):
            violations.append(f"INVALID_MODEL_REFERENCE_ID:{rid}")
            continue
        model_req_by_id[rid] = ird

    # Independently evaluate model requirement-to-candidate mappings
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
                fld = h.field.lower()
                role_ok = (
                    (role == "ACTOR" and fld == "image")
                    or (role == "TARGET" and fld in _TARGET_FIELDS)
                    or (role == "ACTION" and fld in _ACTION_FIELDS)
                    or (role == "CONTEXT" and (fld == "parentimage" or fld in _TARGET_FIELDS))
                )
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

    # 5. Validate LLM-declared branch_local_required_claims ({alias, branch_index})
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

    # 6. Validate LLM-declared alternative_claim_groups (satisfied != all selected)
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

    # 7. Validate ALL aliases in LLM-declared requirement_coverage_claims
    valid_req_ids = {r.requirement_id for r in req_bundle.requirements} | set(model_req_by_id.keys())
    map_by_rid = {m["requirement_id"]: m for m in req_mapping["mappings"]}
    for rc in (declared_requirement_coverage_claims or []):
        rcd = rc.model_dump() if hasattr(rc, "model_dump") else dict(rc)
        rid = str(rcd.get("requirement_id") or "")
        c_als = list(rcd.get("candidate_aliases") or [])
        if rid not in valid_req_ids:
            violations.append(f"INVALID_REQUIREMENT_COVERAGE_ID:{rid}")
            continue
        if not c_als or any(a not in selected_aliases or a not in alias_to_sel for a in c_als):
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

    # 8. Generated objective consistency (independent of original incident coverage)
    obj_audit = audit_objective_predicate_consistency(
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

    # 9. Check deterministic behavioral requirements coverage (keep alt group satisfaction separate from member coverage)
    covered_reqs: List[str] = []
    missing_mandatory_reqs: List[str] = []
    satisfied_alt_groups: List[str] = []
    for req in req_bundle.requirements:
        mp = map_by_rid.get(req.requirement_id) or {}
        req_aliases = [mc["alias"] for mc in (mp.get("matched_candidates") or [])]
        req_sels = {alias_to_sel[a] for a in req_aliases if a in alias_to_sel}

        if req.modality == "GLOBAL_REQUIRED":
            if not req_sels:
                missing_mandatory_reqs.append(req.requirement_id)
                violations.append(f"MISSING_GLOBAL_REQUIREMENT:{req.requirement_id}:{req.source_text_span}")
            elif not dnf_branches or any(not (set(br) & req_sels) for br in dnf_branches):
                missing_mandatory_reqs.append(req.requirement_id)
                violations.append(f"GLOBAL_REQUIREMENT_OMITTED_IN_BRANCH:{req.requirement_id}:{req.source_text_span}")
            else:
                covered_reqs.append(req.requirement_id)
        elif req.modality == "BRANCH_LOCAL_REQUIRED":
            if not req_sels or not any(set(br) & req_sels for br in dnf_branches):
                scope_diags.append(f"BRANCH_LOCAL_REQUIREMENT_UNCOVERED:{req.requirement_id}:{req.source_text_span}")
            else:
                covered_reqs.append(req.requirement_id)
        elif req.modality == "ALTERNATIVE_GROUP_MEMBER":
            # Only mark an individual alternative member covered if its own predicate actually appears in a DNF branch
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

    # Declaring an unsupported requirement or reduced_scope_explicit NEVER turns an incomplete objective into COMPLETE
    hints_complete = req_bundle.extraction_completeness_status == "DETERMINISTIC_HINTS_COMPLETE"
    if declared_unsupported_reqs or reduced_scope_explicit:
        orig_coverage = "EXPLICIT_PARTIAL_SCOPE_DETECTOR" if covered_reqs else "INCOMPLETE"
        if declared_unsupported_reqs:
            scope_diags.append(f"DECLARED_UNSUPPORTED_SCOPE:{declared_unsupported_reqs}")
    elif not hints_complete or unresolved_model_req_ids or missing_mandatory_reqs or violations:
        orig_coverage = "PARTIAL_SCOPE" if covered_reqs else "INCOMPLETE"
        if not reduced_scope_explicit:
            scope_diags.append("UNDECLARED_REDUCED_SCOPE")
    else:
        orig_coverage = "EXTRACTED_HINTS_STRUCTURALLY_COVERED"

    if len(sel_conds) <= 1:
        scope_diags.append("OVERLY_BROAD_SINGLE_PREDICATE_RULE")
    if len(dnf_branches) >= 2:
        norm_branches = [tuple(sorted(br)) for br in dnf_branches]
        if len(norm_branches) != len(set(norm_branches)):
            scope_diags.append("REDUNDANT_DNF_BRANCH")

    struct_ok = len(violations) == 0
    beh_status = (
        "EXTRACTED_REQUIREMENTS_STRUCTURALLY_COVERED"
        if (struct_ok and orig_coverage == "EXTRACTED_HINTS_STRUCTURALLY_COVERED" and not scope_diags)
        else "BEHAVIORAL_COVERAGE_PENDING_REVIEW"
    )
    return {
        "verifier_version": TASK03J_A_VERSION,
        "c0_accepted": True,
        "verified_structural_coverage": struct_ok,
        "verified_evidence_support": True,
        "original_incident_coverage": orig_coverage,
        "generated_objective_consistency": "CONSISTENT" if gen_obj_consistent else "OVERCLAIM",
        "behavioral_status": beh_status,
        "semantic_acceptance_status": "SEMANTIC_ACCEPTANCE_PENDING_RESEARCHER",
        "satisfied_alternative_group_ids": satisfied_alt_groups,
        "covered_requirement_ids": sorted(set(covered_reqs)),
        "unresolved_model_requirement_ids": unresolved_model_req_ids,
        "missing_mandatory_requirement_ids": missing_mandatory_reqs,
        "violations": violations,
        "scope_diagnostics": scope_diags,
    }


def compute_task03j_a_kg_requirement_attribution(
    *,
    config: str,
    fus: Dict[str, Any],
    req_mapping: Dict[str, Any],
    attrs: List[Dict[str, Any]],
    canonical_registry: Dict[str, Any],
    alias_maps: Dict[str, Any],
) -> Dict[str, Any]:
    """P30: Separate candidate availability, structural mapping, verified requirement support & representative origin."""
    g_refs = sum(1 for r in (fus.get("reference_guidance") or []) if r.get("retrieval_origin") == "GRAPH_DISCOVERED")
    origin_by_ref = {
        str(r.get("evidence_id") or ""): str(r.get("retrieval_origin") or "FLAT")
        for r in (fus.get("reference_guidance") or [])
    }
    cand_flat = sum(1 for a in attrs if a.get("attribution_class") == "FLAT_ONLY")
    cand_both = sum(1 for a in attrs if a.get("attribution_class") == "BOTH")
    cand_graph = sum(1 for a in attrs if a.get("attribution_class") == "GRAPH_ONLY")

    rep_graph = sum(
        1 for cc in (canonical_registry.get("canonical_candidates") or [])
        if origin_by_ref.get(str(cc.get("reference_knowledge_id") or ""), "FLAT") == "GRAPH_DISCOVERED"
    )

    # Verified behavioral requirement support (SUPPORTED only, excluding AMBIGUOUS/PARTIALLY_SUPPORTED)
    req_flat_only = 0
    req_both = 0
    req_graph_only = 0
    req_unsupported_or_ambig = 0
    structural_mapped = 0
    for mp in req_mapping["mappings"]:
        if mp["matched_candidates"]:
            structural_mapped += 1
        if mp["support_classification"] != "SUPPORTED":
            req_unsupported_or_ambig += 1
            continue
        classes = set(mp["graph_attribution_classes"])
        if classes == {"GRAPH_ONLY"}:
            req_graph_only += 1
        elif "BOTH" in classes or ("FLAT_ONLY" in classes and "GRAPH_ONLY" in classes):
            req_both += 1
        else:
            req_flat_only += 1

    return {
        "config": config,
        "graph_reference_availability": g_refs,
        "authorized_graph_aliases": len(alias_maps.get("graph_alias_to_item") or {}),
        "candidate_flat_only": cand_flat,
        "candidate_both": cand_both,
        "candidate_graph_only": cand_graph,
        "representative_graph_origin": rep_graph,
        "structural_mapped_requirements": structural_mapped,
        "req_verified_flat_only": req_flat_only,
        "req_verified_both": req_both,
        "req_verified_graph_only": req_graph_only,
        "req_unsupported_or_ambiguous": req_unsupported_or_ambig,
        "potential_graph_exclusive_requirement_support": req_graph_only > 0,
    }


def assess_task03j_a_feasibility(
    *,
    ticket: Dict[str, Any],
    gsel_bundle: GselV2GroundingBundle,
    canonical_registry: Dict[str, Any],
    alias_maps: Dict[str, Any],
    req_bundle: BehavioralRequirementBundle,
    req_mapping: Dict[str, Any],
    max_combinations: int = 128,
) -> Dict[str, Any]:
    """P31: Bounded observation-local joint feasibility search (1 actor + 1..2 companion predicates)."""
    closure = analyze_task03i_c_constraint_closure(
        ticket=ticket,
        gsel_bundle=gsel_bundle,
        alias_maps=alias_maps,
    )
    struct_feasible = bool(closure.get("structural_feasibility"))
    c0_feasible = bool(closure.get("complete_c0_feasibility"))

    map_by_rid = {m["requirement_id"]: m for m in req_mapping["mappings"]}
    has_unsupported_sem = any(
        m["support_classification"] == "UNSUPPORTED_DETECTION_SEMANTICS" for m in req_mapping["mappings"]
    )
    has_insuff_ev = any(
        m["support_classification"] in ("INSUFFICIENT_EVIDENCE", "UNSUPPORTED_TELEMETRY")
        for m in req_mapping["mappings"]
    )

    global_reqs = [r for r in req_bundle.requirements if r.modality == "GLOBAL_REQUIRED"]
    global_req_aliases: Dict[str, Set[str]] = {
        r.requirement_id: {mc["alias"] for mc in (map_by_rid.get(r.requirement_id) or {}).get("matched_candidates") or []}
        for r in global_reqs
    }
    alt_grp_aliases: Dict[str, Set[str]] = {}
    for grp in req_bundle.alternative_groups:
        s: Set[str] = set()
        for rid in grp.member_requirement_ids:
            s |= {mc["alias"] for mc in (map_by_rid.get(rid) or {}).get("matched_candidates") or []}
        alt_grp_aliases[grp.group_id] = s

    # Actual bounded joint search over observation-local candidate combinations
    evaluated = 0
    bound_reached = False
    joint_grounding_feasible = False
    extracted_req_joint_feasible = False

    if struct_feasible and c0_feasible and gsel_bundle.behavioral_hypotheses:
        alias_to_cid = dict(alias_maps.get("candidate_alias_to_id") or {})
        for og in closure["observation_reports"]:
            if not og.get("requirement_closure_feasible"):
                continue
            imgs = [c for c in og["candidates"] if c["field"].lower() == "image" and not c["unknown_requirements"] and (c.get("candidate_id") or c.get("alias") in alias_to_cid)]
            cmds = [c for c in og["candidates"] if c["field"].lower() != "image" and not c["unknown_requirements"] and (c.get("candidate_id") or c.get("alias") in alias_to_cid)]
            if not imgs or not cmds:
                continue
            # Evaluate bounded pairs and triples (1 image + 1..2 command/target predicates)
            for img_c in imgs:
                for k in (1, 2):
                    if len(cmds) < k:
                        continue
                    for cmd_tup in combinations(cmds, k):
                        if evaluated >= max_combinations:
                            bound_reached = True
                            break
                        evaluated += 1
                        combo_aliases = {img_c["alias"]} | {cc["alias"] for cc in cmd_tup}
                        # Verify observation-local C0 grounding
                        sel_cids = [img_c.get("candidate_id") or alias_to_cid[img_c["alias"]]] + [
                            cc.get("candidate_id") or alias_to_cid[cc["alias"]] for cc in cmd_tup
                        ]
                        mat = materialize_gsel_v2_candidates(
                            ticket_id=str(ticket.get("case_id") or "feas"),
                            evidence_bundle_id="feas_chk",
                            title=str(ticket.get("title") or ""),
                            detection_objective=str(ticket.get("description") or ""),
                            logsource_category=str(ticket.get("logsource_category") or ""),
                            selected_candidate_ids=sel_cids,
                            condition=" and ".join(sel_cids),
                            gsel_bundle=gsel_bundle,
                        )
                        if mat.get("status") == "MATERIALIZED" and mat.get("spec_dict"):
                            c0 = verify_task03g_c0(ticket=ticket, spec_dict=mat["spec_dict"], gsel_bundle=gsel_bundle)
                            if c0.get("c0_accepted"):
                                joint_grounding_feasible = True
                                reqs_ok = all(bool(combo_aliases & alset) for alset in global_req_aliases.values())
                                alts_ok = all(bool(combo_aliases & alset) for alset in alt_grp_aliases.values())
                                if reqs_ok and alts_ok:
                                    extracted_req_joint_feasible = True
                                    break
                    if extracted_req_joint_feasible or bound_reached:
                        break
                if extracted_req_joint_feasible or bound_reached:
                    break
            if extracted_req_joint_feasible or bound_reached:
                break

    missing_global = [rid for rid, aset in global_req_aliases.items() if not aset]
    unresolved_reqs = [r.requirement_id for r in req_bundle.requirements if r.modality == "UNRESOLVED"]

    if has_unsupported_sem:
        status = "UNSUPPORTED_DETECTION_SEMANTICS"
    elif not gsel_bundle.behavioral_hypotheses or (has_insuff_ev and not struct_feasible):
        status = "INSUFFICIENT_EVIDENCE"
    elif not struct_feasible or not c0_feasible or not joint_grounding_feasible:
        status = "NO_SUPPORTED_CANDIDATE_MAPPING"
    elif not extracted_req_joint_feasible:
        status = "PARTIAL_BEHAVIORAL_SCOPE_REPRESENTABLE" if not bound_reached else "SEARCH_BOUND_REACHED_INCOMPLETE"
    elif req_bundle.extraction_completeness_status != "DETERMINISTIC_HINTS_COMPLETE" or unresolved_reqs:
        status = "EXTRACTION_COMPLETENESS_UNCERTAIN"
    else:
        status = "REQUIRED_DIMENSIONS_REPRESENTABLE"

    if bound_reached:
        completion_status = "SEARCH_BOUND_REACHED"
    elif extracted_req_joint_feasible:
        completion_status = "WITNESS_FOUND"
    else:
        completion_status = "SEARCH_EXHAUSTED_WITHIN_SPECIFIED_GRAMMAR"

    return {
        "feasibility_version": TASK03J_A_VERSION,
        "structural_feasibility": struct_feasible,
        "c0_grounding_feasible": c0_feasible,
        "joint_grounding_feasible": joint_grounding_feasible,
        "extracted_requirement_joint_feasible": extracted_req_joint_feasible,
        "extraction_completeness_status": req_bundle.extraction_completeness_status,
        "partial_scope_feasible": joint_grounding_feasible and not extracted_req_joint_feasible,
        "required_dimensions_representable": status == "REQUIRED_DIMENSIONS_REPRESENTABLE",
        "feasibility_status": status,
        "missing_global_requirement_ids": missing_global,
        "unresolved_requirement_ids": unresolved_reqs,
        "search_grammar_scope": "1_actor_plus_at_most_2_companion_predicates",
        "search_bounds_max_combinations": max_combinations,
        "evaluated_combinations": evaluated,
        "search_completion_status": completion_status,
    }
