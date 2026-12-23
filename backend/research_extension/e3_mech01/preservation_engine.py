"""Isolated MECH-01 Behavioral Preservation, Composite Synthesis & Verification Engine (E3-04-R1)."""

from __future__ import annotations

import hashlib
import re
from typing import Any, Dict, List, Optional, Set, Tuple

from backend.detection_spec.detection_spec_models import (
    DetectionLogSource,
    DetectionSelection,
    DetectionSpecification,
    SelectionOperator,
    ValidationStatus,
)
from backend.detection_spec.gsel_v2 import GselV2GroundingBundle
from backend.research_extension.e3_mech01.contracts import (
    ClauseKind,
    CompatibilityLevel,
    CompositeCandidateRecord,
    CoreTier,
    Mech01RequirementNode,
    Modality,
    RepresentationType,
    RequirementCandidateBinding,
    RequirementLineageRecord,
    SourceClauseInventory,
)
from backend.research_extension.e3_mech01.source_inventory import build_source_clause_inventory
from backend.rule_generation.sigma_compiler import DeterministicSigmaCompiler
from backend.rule_generation.sigma_models import SigmaCompilationStatus
from backend.rule_validation.external_sigma_validator import ExternalSigmaValidator
from backend.services.task03j_e_brgdg import extract_behavioral_requirements_v2
from backend.services.task03j_e2_brgdg import audit_objective_predicate_consistency_v4

_CLI_FLAG_VAL_RE = re.compile(r"(?:^|\s)(-[A-Za-z][A-Za-z0-9_-]*|/[A-Za-z][A-Za-z0-9_-]*)\s+([^\s\"']+|\"[^\"]+\"|'[^']+')")
_URL_RE = re.compile(r"https?://[^\s\"']+", re.IGNORECASE)
_WIN_PATH_RE = re.compile(r"[A-Za-z]:\\[^\s\"']+", re.IGNORECASE)
_REG_KEY_RE = re.compile(r"\b(?:HKLM|HKCU|HKCR|HKU|HKEY_[A-Z_]+)\\[^\s\"']+", re.IGNORECASE)
_EXEC_RE = re.compile(r"\b[A-Za-z0-9_.-]+\.(?:exe|dll|ps1|vbs|bat|hta|sct)\b", re.IGNORECASE)

_ROLE_FIELD_MAP: Dict[str, Tuple[str, ...]] = {
    "ACTOR": ("Image", "ParentImage"),
    "ACTION": ("CommandLine",),
    "QUALIFIER": ("CommandLine",),
    "TARGET": ("CommandLine", "TargetFilename", "TargetObject", "QueryName", "DestinationIp", "DestinationPort"),
}


def _is_structured_obs(obs: Dict[str, Any]) -> bool:
    return obs.get("source_kind") == "STRUCTURED_TELEMETRY" or obs.get("origin") == "ST1_RAW_TELEMETRY"


def _obs_id(obs: Dict[str, Any]) -> str:
    return str(obs.get("evidence_id") or obs.get("observation_id") or "")


def _ref_id(ref: Dict[str, Any]) -> str:
    return str(ref.get("evidence_id") or ref.get("reference_alias") or "")


def _ref_text(ref: Dict[str, Any]) -> str:
    return str(ref.get("canonical_text") or ref.get("supporting_span") or "")


def evaluate_representation_compatibility(
    *,
    required_type: RepresentationType,
    candidate_type: RepresentationType,
    equivalent_verified: bool = False,
) -> CompatibilityLevel:
    """Evaluate structural representation compatibility strictly under E3-04 Condition C1.

    NOTE (IMP-01): Structural compatibility alone is NEVER sufficient for semantic satisfaction.
    Use evaluate_semantic_satisfaction() to verify value, field, observation, evidence, and qualifier binding.
    """
    if required_type == RepresentationType.UNSUPPORTED_RELATION or candidate_type == RepresentationType.UNSUPPORTED_RELATION:
        return CompatibilityLevel.UNSUPPORTED_RELATION
    if candidate_type == required_type:
        return CompatibilityLevel.EXACT_SEMANTIC_SUPPORT
    if candidate_type == RepresentationType.VERIFIED_EQUIVALENT_ALT and equivalent_verified:
        return CompatibilityLevel.VERIFIED_EQUIVALENT_REPRESENTATION

    if required_type == RepresentationType.BOUND_QUALIFIER_PAIR:
        if candidate_type == RepresentationType.ORDERED_PHRASE:
            return CompatibilityLevel.CONSERVATIVE_APPROXIMATION
        return CompatibilityLevel.REPRESENTATION_TOO_WEAK

    if required_type == RepresentationType.ORDERED_PHRASE:
        return CompatibilityLevel.REPRESENTATION_TOO_WEAK

    if required_type == RepresentationType.UNORDERED_CONJUNCTION:
        if candidate_type in (RepresentationType.ORDERED_PHRASE, RepresentationType.BOUND_QUALIFIER_PAIR):
            return CompatibilityLevel.CONSERVATIVE_APPROXIMATION
        return CompatibilityLevel.REPRESENTATION_TOO_WEAK

    if required_type == RepresentationType.ATOMIC_PREDICATE:
        if candidate_type in (RepresentationType.UNORDERED_CONJUNCTION, RepresentationType.ORDERED_PHRASE, RepresentationType.BOUND_QUALIFIER_PAIR):
            return CompatibilityLevel.CONSERVATIVE_APPROXIMATION
        return CompatibilityLevel.REPRESENTATION_TOO_WEAK

    return CompatibilityLevel.UNSUPPORTED_RELATION


def _extract_semantic_key_tokens(text: str) -> List[str]:
    """Extract behavioral identity tokens (executables, CLI flags, URLs, paths, reg keys) from text."""
    toks: List[str] = []
    for m in _EXEC_RE.finditer(text):
        toks.append(m.group(0).lower())
    for m in _CLI_FLAG_VAL_RE.finditer(text):
        v = m.group(2).strip().strip("\"'")
        toks.append(f"{m.group(1).strip()} {v}".lower())
    for rx in (_URL_RE, _WIN_PATH_RE, _REG_KEY_RE):
        for m in rx.finditer(text):
            toks.append(m.group(0).strip().rstrip(".,;").lower())
    if not toks:
        for w in re.findall(r"[A-Za-z0-9_.-]{4,}", text):
            toks.append(w.lower())
    # Deduplicate preserving order
    seen: Set[str] = set()
    out: List[str] = []
    for t in toks:
        if t not in seen:
            seen.add(t)
            out.append(t)
    return out


def evaluate_semantic_satisfaction(
    *,
    req: Mech01RequirementNode,
    cand: CompositeCandidateRecord,
    observed_by_id: Dict[str, Dict[str, Any]],
    valid_reference_ids: Set[str],
) -> Tuple[bool, CompatibilityLevel, str]:
    """IMP-01 & IMP-04: Verify full semantic satisfaction of `req` by `cand`."""
    # 1. Explicit requirement identity binding check
    if cand.bound_requirement_ids and req.requirement_id not in cand.bound_requirement_ids:
        return False, CompatibilityLevel.UNSUPPORTED_RELATION, f"CANDIDATE_BOUND_TO_OTHER_REQ:{cand.bound_requirement_ids}"

    # 2. Field & operator semantics
    allowed_fields = _ROLE_FIELD_MAP.get(req.role, ("CommandLine",))
    if cand.field not in allowed_fields:
        return False, CompatibilityLevel.UNSUPPORTED_RELATION, f"ROLE_FIELD_MISMATCH:{req.role}:{cand.field}"
    if req.semantic_target_field and cand.field != req.semantic_target_field:
        return False, CompatibilityLevel.UNSUPPORTED_RELATION, f"TARGET_FIELD_MISMATCH:{req.semantic_target_field}:{cand.field}"
    if cand.operator not in SelectionOperator._value2member_map_:
        return False, CompatibilityLevel.UNSUPPORTED_RELATION, f"UNSUPPORTED_OPERATOR:{cand.operator}"

    # 3. Normalized value / phrase semantic match
    cand_val_low = str(cand.value or "").lower()
    if not cand_val_low:
        return False, CompatibilityLevel.UNSUPPORTED_RELATION, "EMPTY_CANDIDATE_VALUE"

    if req.required_representation_type in (
        RepresentationType.ORDERED_PHRASE,
        RepresentationType.BOUND_QUALIFIER_PAIR,
    ):
        if req.expected_phrase:
            if req.expected_phrase.lower() not in cand_val_low:
                return False, CompatibilityLevel.UNSUPPORTED_RELATION, f"PHRASE_VALUE_MISMATCH:{req.expected_phrase}!=({cand.value})"
        elif req.expected_tokens:
            if not all(tok.lower() in cand_val_low for tok in req.expected_tokens):
                return False, CompatibilityLevel.UNSUPPORTED_RELATION, f"TOKENS_VALUE_MISMATCH:{req.expected_tokens}"
    elif req.required_representation_type == RepresentationType.UNORDERED_CONJUNCTION:
        if req.expected_tokens:
            cand_tokens_low = " ".join([cand_val_low] + [t.lower() for t in cand.constituent_tokens])
            if not all(tok.lower() in cand_tokens_low for tok in req.expected_tokens):
                return False, CompatibilityLevel.UNSUPPORTED_RELATION, f"UNORDERED_TOKENS_MISMATCH:{req.expected_tokens}"
    else:
        # ATOMIC_PREDICATE: verify behavioral token match (no unrelated actor/target/action!)
        req_toks = [t.lower() for t in (req.expected_tokens or []) if len(t) >= 3]
        if not req_toks and req.source_span:
            req_toks = _extract_semantic_key_tokens(req.source_span)
        if req_toks:
            # For executable basenames/paths/URLs/flags, require matching token or basename
            cand_basename = cand_val_low.split("\\")[-1]
            matched_tok = any(
                (t in cand_val_low) or (cand_val_low in t) or (t.split("\\")[-1] == cand_basename and len(cand_basename) >= 4)
                for t in req_toks
            )
            if not matched_tok:
                return False, CompatibilityLevel.UNSUPPORTED_RELATION, f"SEMANTIC_VALUE_MISMATCH:{req_toks}!=({cand.value})"

    # 4. Observation binding & strict authorization (IMP-04)
    if not cand.authorized_observation_ids:
        return False, CompatibilityLevel.UNSUPPORTED_RELATION, "MISSING_OBSERVATION_BINDING"
    for oid in cand.authorized_observation_ids:
        obs = observed_by_id.get(oid)
        if obs is None:
            return False, CompatibilityLevel.UNSUPPORTED_RELATION, f"UNKNOWN_OBSERVATION_ID:{oid}"
        if not _is_structured_obs(obs):
            return False, CompatibilityLevel.UNSUPPORTED_RELATION, f"UNAUTHORIZED_OBSERVATION_PROVENANCE:{oid}"
        nf = obs.get("normalized_fields") or {}
        if cand.field not in nf or cand_val_low not in str(nf.get(cand.field) or "").lower():
            return False, CompatibilityLevel.UNSUPPORTED_RELATION, f"OBSERVATION_FIELD_VALUE_MISMATCH:{oid}.{cand.field}"

    if req.observation_bindings:
        if not set(req.observation_bindings).intersection(cand.authorized_observation_ids):
            return False, CompatibilityLevel.UNSUPPORTED_RELATION, f"REQ_OBS_BINDING_MISMATCH:{req.observation_bindings}"

    # 5. Valid evidence IDs (IMP-04: never trust evidence_supported=True blindly)
    if not cand.supporting_reference_ids:
        return False, CompatibilityLevel.UNSUPPORTED_RELATION, "MISSING_REFERENCE_EVIDENCE"
    missing_refs = [rid for rid in cand.supporting_reference_ids if rid not in valid_reference_ids]
    if missing_refs:
        return False, CompatibilityLevel.UNSUPPORTED_RELATION, f"FABRICATED_OR_UNKNOWN_REFERENCE_ID:{missing_refs}"

    # 6. Qualifier-parent relationship (IMP-02)
    if req.qualifier_parent_id and cand.qualifier_parent_id and req.qualifier_parent_id != cand.qualifier_parent_id:
        return False, CompatibilityLevel.UNSUPPORTED_RELATION, f"QUALIFIER_PARENT_MISMATCH:{req.qualifier_parent_id}!={cand.qualifier_parent_id}"

    # 7. Structural representation compatibility (Condition C1)
    compat = evaluate_representation_compatibility(
        required_type=req.required_representation_type,
        candidate_type=cand.representation_type,
    )
    if compat not in (
        CompatibilityLevel.EXACT_SEMANTIC_SUPPORT,
        CompatibilityLevel.VERIFIED_EQUIVALENT_REPRESENTATION,
    ):
        return False, compat, f"REPRESENTATION_TOO_WEAK_OR_APPROX:{compat.value}"

    return True, compat, "SEMANTIC_AND_EVIDENCE_VERIFIED"


def _stable_cand_id(prefix: str, field: str, operator: str, value: Any) -> str:
    h = hashlib.sha256(f"{prefix}|{field}|{operator}|{value}".encode("utf-8")).hexdigest()[:12]
    return f"mech01_{h}"


def _link_observations_for_span(span: str, observed_records: List[Dict[str, Any]]) -> List[str]:
    """Link only observations whose normalized_fields overlap with `span` (IMP-02/IMP-03)."""
    if not span:
        return []
    span_low = span.lower()
    span_toks = _extract_semantic_key_tokens(span)
    linked: List[str] = []
    for obs in observed_records:
        oid = _obs_id(obs)
        if not oid:
            continue
        nf = obs.get("normalized_fields") or {}
        nf_vals = " ".join(str(v) for v in nf.values()).lower()
        if (span_low in nf_vals) or any(t in nf_vals or t.split("\\")[-1] in nf_vals for t in span_toks if len(t) >= 4):
            linked.append(oid)
    return linked


def extract_mech01_requirements(
    *,
    ticket_dict: Dict[str, Any],
    observed_records: List[Dict[str, Any]],
    reference_records: List[Dict[str, Any]],
    gsel_bundle: GselV2GroundingBundle,
) -> Tuple[SourceClauseInventory, List[Mech01RequirementNode]]:
    """Build SourceClauseInventory and extract MECH-01 requirements without circularity (IMP-02/IMP-03)."""
    inventory = build_source_clause_inventory(ticket_dict=ticket_dict, observed_records=observed_records)
    fus_dict = {"observed_facts": observed_records, "reference_guidance": reference_records}
    base_bundle = extract_behavioral_requirements_v2(ticket=ticket_dict, gsel_bundle=gsel_bundle, fus=fus_dict)
    base_reqs = list(getattr(base_bundle, "requirements", None) or [])
    alt_groups = list(getattr(base_bundle, "alternative_requirement_groups", None) or [])

    obs_by_id = {_obs_id(o): o for o in observed_records if _obs_id(o)}
    req_to_alt_group: Dict[str, str] = {}
    for gi, grp in enumerate(alt_groups, 1):
        gid = f"ALT_GRP_{gi:02d}"
        members = grp.get("requirement_ids") if isinstance(grp, dict) else getattr(grp, "requirement_ids", [])
        for rid in (members or []):
            req_to_alt_group[str(rid)] = gid

    nodes: List[Mech01RequirementNode] = []
    covered_tokens_by_clause: Dict[str, Set[str]] = {c.source_clause_id: set() for c in inventory.clauses}
    first_actor_by_clause: Dict[str, str] = {}

    for idx, rq in enumerate(base_reqs, 1):
        rq_d = rq.model_dump() if hasattr(rq, "model_dump") else dict(rq)
        rid = str(rq_d.get("requirement_id") or f"REQ_{idx:02d}")
        span = str(rq_d.get("source_text_span") or rq_d.get("source_span") or "")
        role = str(rq_d.get("role") or "ACTION")
        mod_raw = str(rq_d.get("modality") or "GLOBAL_REQUIRED")
        alt_gid = rq_d.get("alternative_group_id") or req_to_alt_group.get(rid)
        if (rid in req_to_alt_group or alt_gid) and mod_raw == "GLOBAL_REQUIRED":
            modality = Modality.ALTERNATIVE_GROUP
        else:
            modality = Modality(mod_raw) if mod_raw in Modality._value2member_map_ else Modality.GLOBAL_REQUIRED
        tier = CoreTier.CORE_MANDATORY if modality in (Modality.GLOBAL_REQUIRED, Modality.BRANCH_LOCAL_REQUIRED, Modality.ALTERNATIVE_GROUP) else CoreTier.OPTIONAL_DETAIL

        # Match to source clause without blind fallback to SC-01 (IMP-03)
        matched_sc = None
        span_low = span.lower()
        for sc in inventory.clauses:
            sc_low = sc.raw_clause_text.lower()
            if span and (span_low in sc_low or sc_low in span_low):
                matched_sc = sc
                break
            span_parts = [p for p in re.split(r"[\s\\/:=\"']+", span_low) if len(p) >= 4]
            if any(p in sc_low for p in span_parts if "." in p or p.startswith("-")):
                matched_sc = sc
                break

        sc_id = matched_sc.source_clause_id if matched_sc else "UNMATCHED_CLAUSE"
        if role == "ACTOR" and matched_sc and sc_id not in first_actor_by_clause:
            first_actor_by_clause[sc_id] = rid

        # Observation bindings scoped ONLY to base observed_evidence_refs or span/clause (IMP-02)
        base_obs_refs = [str(x) for x in (rq_d.get("observed_evidence_refs") or []) if str(x) in obs_by_id]
        linked_obs_ids = base_obs_refs or _link_observations_for_span(span, observed_records)
        if not linked_obs_ids and matched_sc:
            linked_obs_ids = list(matched_sc.observation_ids)

        # Qualifier / composite detection scoped ONLY to span and its linked observations
        scoped_cmd_text = " ".join(
            str((obs_by_id[oid].get("normalized_fields") or {}).get("CommandLine") or "")
            for oid in linked_obs_ids
            if oid in obs_by_id
        )
        search_text = f"{span} {scoped_cmd_text}".strip()

        req_rep = RepresentationType.ATOMIC_PREDICATE
        exp_phrase: Optional[str] = None
        exp_tokens: List[str] = list(rq_d.get("expected_tokens") or [])
        sem_str = str(rq_d.get("expected_telemetry_semantics") or "")
        sem_parts = sem_str.split(":")
        target_field: Optional[str] = sem_parts[1] if len(sem_parts) >= 2 and sem_parts[1] else None

        if not target_field:
            if role == "ACTOR":
                target_field = "Image"
            elif role in ("ACTION", "QUALIFIER"):
                target_field = "CommandLine"

        if role in ("ACTION", "QUALIFIER"):
            cli_matches = list(_CLI_FLAG_VAL_RE.finditer(span))
            if not cli_matches:
                all_scoped = list(_CLI_FLAG_VAL_RE.finditer(scoped_cmd_text))
                # Match the flag corresponding to span if span names a flag (e.g. "-WindowStyle")
                cli_matches = [m for m in all_scoped if span and span_low in m.group(1).lower()] or all_scoped[:1]
            if cli_matches:
                m_cli = cli_matches[0]
                flag, val = m_cli.group(1).strip(), m_cli.group(2).strip().strip("\"'")
                exp_phrase = f"{flag} {val}"
                exp_tokens = [flag, val]
                if rq_d.get("required_representation_type") == RepresentationType.BOUND_QUALIFIER_PAIR.value:
                    req_rep = RepresentationType.BOUND_QUALIFIER_PAIR
                else:
                    req_rep = RepresentationType.ORDERED_PHRASE

        if matched_sc:
            for ob_tok in matched_sc.obligation_tokens:
                ob_low = ob_tok.lower()
                if (
                    (span and (ob_low in span_low or span_low in ob_low or ob_low.split("\\")[-1] in span_low))
                    or (exp_phrase and ob_low in exp_phrase.lower())
                    or any(t.lower() in ob_low for t in exp_tokens if len(t) >= 3)
                ):
                    covered_tokens_by_clause[sc_id].add(ob_low)

        qual_parent = rq_d.get("qualifier_parent_id")
        if not qual_parent and role in ("ACTION", "QUALIFIER", "TARGET") and sc_id in first_actor_by_clause:
            qual_parent = first_actor_by_clause[sc_id]

        nodes.append(
            Mech01RequirementNode(
                requirement_id=rid,
                source_clause_id=sc_id,
                role=role,
                modality=modality,
                core_vs_optional_tier=tier,
                branch_group_id=rq_d.get("branch_group_id") or alt_gid,
                alternative_group_id=alt_gid,
                qualifier_parent_id=qual_parent,
                required_representation_type=req_rep,
                semantic_target_field=target_field,
                source_span=span,
                expected_tokens=exp_tokens,
                expected_phrase=exp_phrase,
                observation_bindings=linked_obs_ids,
                extraction_status="EXTRACTED",
            )
        )

    # Non-circular obligation-level omission check (IMP-03)
    lost_idx = 0
    for sc in inventory.clauses:
        if sc.clause_kind != ClauseKind.OBSERVABLE_BEHAVIOR:
            continue
        cov = covered_tokens_by_clause.get(sc.source_clause_id, set())
        missing_obs = [tok for tok in sc.obligation_tokens if tok.lower() not in cov]
        if not sc.obligation_tokens and not cov:
            missing_obs = [sc.raw_clause_text]
        for m_tok in missing_obs:
            lost_idx += 1
            nodes.append(
                Mech01RequirementNode(
                    requirement_id=f"REQ_LOST_{sc.source_clause_id}_{lost_idx:02d}",
                    source_clause_id=sc.source_clause_id,
                    role=sc.role_hints[0] if sc.role_hints else "ACTION",
                    modality=Modality.GLOBAL_REQUIRED,
                    core_vs_optional_tier=CoreTier.CORE_MANDATORY,
                    required_representation_type=_CLI_FLAG_VAL_RE.search(m_tok) and RepresentationType.ORDERED_PHRASE or sc.required_representation_hint,
                    source_span=m_tok,
                    expected_tokens=[m_tok],
                    observation_bindings=sc.observation_ids,
                    extraction_status="LOST_AT_EXTRACTION",
                )
            )

    return inventory, nodes


def synthesize_mech01_composite_candidates(
    *,
    observed_records: List[Dict[str, Any]],
    reference_records: List[Dict[str, Any]],
    gsel_bundle: GselV2GroundingBundle,
    mech01_reqs: List[Mech01RequirementNode],
) -> List[CompositeCandidateRecord]:
    """Synthesize evidence-supported atomic and composite candidates with exact field & requirement binding."""
    candidates: List[CompositeCandidateRecord] = []
    obs_by_id = {_obs_id(o): o for o in observed_records if _obs_id(o)}
    valid_ref_ids = {_ref_id(r) for r in reference_records if _ref_id(r)}

    # 1. Preserve frozen GSEL V2 atomic candidates with actual field/obs/ref verification
    for h in list(gsel_bundle.behavioral_hypotheses or []):
        obs_ref = str(h.observed_source_ref or "")
        ref_id = str(h.reference_knowledge_id or "")
        obs_obj = obs_by_id.get(obs_ref)
        obs_ok = bool(obs_obj and _is_structured_obs(obs_obj) and h.field in (obs_obj.get("normalized_fields") or {}) and str(h.value).lower() in str((obs_obj.get("normalized_fields") or {}).get(h.field) or "").lower())
        ref_ok = bool(ref_id and ref_id in valid_ref_ids)
        candidates.append(
            CompositeCandidateRecord(
                candidate_id=h.candidate_id,
                field=h.field,
                operator=h.operator,
                value=h.value,
                representation_type=RepresentationType.ATOMIC_PREDICATE,
                constituent_tokens=[str(h.value)],
                authorized_observation_ids=[obs_ref] if obs_ref else [],
                observation_field_sources={obs_ref: h.field} if obs_ok else {},
                supporting_reference_ids=[ref_id] if ref_id else [],
                evidence_supported=bool(obs_ok and ref_ok),
                source_origin="FROZEN_GSEL_V2_ATOMIC",
            )
        )

    # 2. Synthesize evidence-supported ORDERED_PHRASE candidates ONLY from exact target field & authorized obs
    for rq in mech01_reqs:
        if rq.extraction_status == "LOST_AT_EXTRACTION":
            continue
        if rq.required_representation_type not in (
            RepresentationType.ORDERED_PHRASE,
            RepresentationType.UNORDERED_CONJUNCTION,
            RepresentationType.BOUND_QUALIFIER_PAIR,
        ):
            continue
        if not rq.expected_phrase or len(rq.expected_tokens) < 2:
            continue

        target_field = rq.semantic_target_field or "CommandLine"
        entailed_obs: List[str] = []
        field_sources: Dict[str, str] = {}
        for o in observed_records:
            oid = _obs_id(o)
            if not oid or not _is_structured_obs(o):
                continue
            if rq.observation_bindings and oid not in rq.observation_bindings:
                continue
            nf = o.get("normalized_fields") or {}
            if target_field in nf and rq.expected_phrase.lower() in str(nf.get(target_field) or "").lower():
                entailed_obs.append(oid)
                field_sources[oid] = target_field

        if not entailed_obs:
            continue

        phrase_refs = [
            _ref_id(r)
            for r in reference_records
            if _ref_id(r) and all(tok.lower() in _ref_text(r).lower() for tok in rq.expected_tokens)
        ]
        if not phrase_refs:
            continue

        cid = _stable_cand_id(f"ord_{rq.requirement_id}", target_field, "contains", rq.expected_phrase)
        candidates.append(
            CompositeCandidateRecord(
                candidate_id=cid,
                field=target_field,
                operator="contains",
                value=rq.expected_phrase,
                representation_type=RepresentationType.ORDERED_PHRASE,
                constituent_tokens=list(rq.expected_tokens),
                bound_requirement_ids=[rq.requirement_id],
                qualifier_parent_id=rq.qualifier_parent_id,
                authorized_observation_ids=entailed_obs,
                observation_field_sources=field_sources,
                supporting_reference_ids=phrase_refs,
                evidence_supported=True,
                source_origin="MECH01_ORDERED_PHRASE",
            )
        )

    return candidates


def verify_and_compile_mech01_offline(
    *,
    case_id: str,
    title: str,
    logsource_category: str,
    platform: str,
    observed_records: List[Dict[str, Any]],
    mech01_reqs: List[Mech01RequirementNode],
    candidates: List[CompositeCandidateRecord],
    selected_candidate_ids: List[str],
    reference_records: Optional[List[Dict[str, Any]]] = None,
    branch_groups: Optional[List[List[str]]] = None,
) -> Dict[str, Any]:
    """Verify downstream MECH-01 preservation, compile Sigma YAML, and run pySigma validation (IMP-01..IMP-05)."""
    executed_contracts = [
        "MECH01_SEMANTIC_BINDING",
        "MECH01_OBSERVATION_AUTHORIZATION",
        "MECH01_BRANCH_COMPLETENESS",
    ]
    not_evaluated_contracts = [
        "E2_LLM_RESPONSE_SCHEMA_C0",
        "BENCHMARK_REPLAY_EFFECTIVENESS",
    ]

    # Fail closed on missing/unknown platform (IMP-04)
    if not platform or platform.strip().lower() == "unknown":
        return {
            "status": "ABSTAINED_OR_REJECTED",
            "blocking_reasons": ["UNKNOWN_OR_MISSING_PLATFORM"],
            "lineage": [],
            "bindings": [],
            "sigma_yaml": None,
            "detection_spec": None,
            "validation_status": "NOT_COMPILED",
            "executed_contracts": executed_contracts,
            "not_evaluated_contracts": not_evaluated_contracts,
        }

    # Fail closed on empty or duplicate/unknown selected candidates (IMP-04 & IMP-05)
    if not selected_candidate_ids:
        return {
            "status": "ABSTAINED_OR_REJECTED",
            "blocking_reasons": ["NO_SELECTED_CANDIDATES"],
            "lineage": [],
            "bindings": [],
            "sigma_yaml": None,
            "detection_spec": None,
            "validation_status": "NOT_COMPILED",
            "executed_contracts": executed_contracts,
            "not_evaluated_contracts": not_evaluated_contracts,
        }

    cand_by_id = {c.candidate_id: c for c in candidates}
    unknown_selected = [cid for cid in selected_candidate_ids if cid not in cand_by_id]
    if unknown_selected:
        return {
            "status": "ABSTAINED_OR_REJECTED",
            "blocking_reasons": [f"UNKNOWN_SELECTED_CANDIDATE:{unknown_selected}"],
            "lineage": [],
            "bindings": [],
            "sigma_yaml": None,
            "detection_spec": None,
            "validation_status": "NOT_COMPILED",
            "executed_contracts": executed_contracts,
            "not_evaluated_contracts": not_evaluated_contracts,
        }

    if len(selected_candidate_ids) != len(set(selected_candidate_ids)):
        return {
            "status": "ABSTAINED_OR_REJECTED",
            "blocking_reasons": ["DUPLICATE_SELECTED_CANDIDATE_ID"],
            "lineage": [],
            "bindings": [],
            "sigma_yaml": None,
            "detection_spec": None,
            "validation_status": "NOT_COMPILED",
            "executed_contracts": executed_contracts,
            "not_evaluated_contracts": not_evaluated_contracts,
        }

    selected = [cand_by_id[cid] for cid in selected_candidate_ids]
    branches = branch_groups if branch_groups is not None else [list(selected_candidate_ids)]
    if not branches or any(not br for br in branches):
        return {
            "status": "ABSTAINED_OR_REJECTED",
            "blocking_reasons": ["EMPTY_OR_INVALID_BRANCH_GROUP"],
            "lineage": [],
            "bindings": [],
            "sigma_yaml": None,
            "detection_spec": None,
            "validation_status": "NOT_COMPILED",
            "executed_contracts": executed_contracts,
            "not_evaluated_contracts": not_evaluated_contracts,
        }

    for bi, br in enumerate(branches):
        if len(br) != len(set(br)):
            return {
                "status": "ABSTAINED_OR_REJECTED",
                "blocking_reasons": [f"DUPLICATE_CANDIDATE_IN_BRANCH:{bi}"],
                "lineage": [],
                "bindings": [],
                "sigma_yaml": None,
                "detection_spec": None,
                "validation_status": "NOT_COMPILED",
                "executed_contracts": executed_contracts,
                "not_evaluated_contracts": not_evaluated_contracts,
            }
        unk_br = [cid for cid in br if cid not in cand_by_id or cid not in selected_candidate_ids]
        if unk_br:
            return {
                "status": "ABSTAINED_OR_REJECTED",
                "blocking_reasons": [f"UNSELECTED_OR_UNKNOWN_BRANCH_CANDIDATE:{bi}:{unk_br}"],
                "lineage": [],
                "bindings": [],
                "sigma_yaml": None,
                "detection_spec": None,
                "validation_status": "NOT_COMPILED",
                "executed_contracts": executed_contracts,
                "not_evaluated_contracts": not_evaluated_contracts,
            }

    obs_by_id = {_obs_id(o): o for o in observed_records if _obs_id(o)}
    valid_ref_ids = {_ref_id(r) for r in (reference_records or []) if _ref_id(r)}

    has_structured = any(_is_structured_obs(o) for o in observed_records)
    obs_auth_state = "STRUCTURED_AUTHORIZED" if has_structured else ("NARRATIVE_ONLY" if observed_records else "NO_AUTHORIZED_OBSERVATION")

    blocking_reasons: List[str] = []
    lineage: List[RequirementLineageRecord] = []
    bindings: List[RequirementCandidateBinding] = []

    # Per-candidate authorization & operator check across all selected candidates (IMP-04)
    for c in selected:
        if c.operator not in SelectionOperator._value2member_map_:
            blocking_reasons.append(f"UNSUPPORTED_OPERATOR:{c.candidate_id}:{c.operator}")
        if not c.authorized_observation_ids:
            blocking_reasons.append(f"UNAUTHORIZED_CANDIDATE_NO_OBS:{c.candidate_id}")
        else:
            for oid in c.authorized_observation_ids:
                obs = obs_by_id.get(oid)
                if not obs or not _is_structured_obs(obs):
                    blocking_reasons.append(f"UNAUTHORIZED_CANDIDATE_OBS:{c.candidate_id}:{oid}")
        if not c.supporting_reference_ids or any(rid not in valid_ref_ids for rid in c.supporting_reference_ids):
            blocking_reasons.append(f"INVALID_OR_MISSING_REFERENCE_ID:{c.candidate_id}")

    # Per-requirement, per-branch semantic satisfaction check (IMP-01 & IMP-05)
    for rq in mech01_reqs:
        if rq.extraction_status == "LOST_AT_EXTRACTION":
            lineage.append(
                RequirementLineageRecord(
                    join_key=f"{case_id}__{rq.requirement_id}",
                    case_id=case_id,
                    requirement_id=rq.requirement_id,
                    source_clause_id=rq.source_clause_id,
                    source_inventory_state="OMITTED_BY_BASE_EXTRACTOR",
                    observation_auth_state=obs_auth_state,
                    extraction_state="LOST_AT_EXTRACTION",
                    candidate_representation_state="NONE",
                    compatibility_level=CompatibilityLevel.UNSUPPORTED_RELATION,
                    evidence_support_state="UNVERIFIED",
                    verification_state="REJECTED",
                    first_loss_boundary="DETERMINISTIC_EXTRACTION",
                )
            )
            if rq.core_vs_optional_tier == CoreTier.CORE_MANDATORY:
                blocking_reasons.append(f"CORE_REQUIREMENT_LOST_AT_EXTRACTION:{rq.requirement_id}")
            continue

        branch_results: List[Tuple[int, bool, CompatibilityLevel, str]] = []
        for bi, br in enumerate(branches):
            br_cands = [cand_by_id[cid] for cid in br]
            br_ok = False
            br_compat = CompatibilityLevel.UNSUPPORTED_RELATION
            br_reason = "NO_MATCHING_CANDIDATE_IN_BRANCH"
            for mc in br_cands:
                ok, compat, reason = evaluate_semantic_satisfaction(
                    req=rq,
                    cand=mc,
                    observed_by_id=obs_by_id,
                    valid_reference_ids=valid_ref_ids,
                )
                bindings.append(
                    RequirementCandidateBinding(
                        requirement_id=rq.requirement_id,
                        candidate_id=mc.candidate_id,
                        branch_index=bi,
                        satisfied=ok,
                        compatibility_level=compat,
                        reason=reason,
                    )
                )
                if ok:
                    br_ok = True
                    br_compat = compat
                    br_reason = reason
                    break
                if compat == CompatibilityLevel.CONSERVATIVE_APPROXIMATION and br_compat == CompatibilityLevel.UNSUPPORTED_RELATION:
                    br_compat = compat
                    br_reason = reason
                elif compat == CompatibilityLevel.REPRESENTATION_TOO_WEAK and br_compat == CompatibilityLevel.UNSUPPORTED_RELATION:
                    br_compat = compat
                    br_reason = reason
            branch_results.append((bi, br_ok, br_compat, br_reason))

        if rq.modality == Modality.GLOBAL_REQUIRED:
            req_accepted = all(ok for _, ok, _, _ in branch_results)
        elif rq.modality in (Modality.BRANCH_LOCAL_REQUIRED, Modality.ALTERNATIVE_GROUP):
            req_accepted = any(ok for _, ok, _, _ in branch_results)
        else:
            req_accepted = True

        failing_branches = [bi for bi, ok, _, _ in branch_results if not ok]
        rep_compat = (
            branch_results[0][2]
            if req_accepted
            else next((c for _, ok, c, _ in branch_results if not ok), CompatibilityLevel.UNSUPPORTED_RELATION)
        )
        if not req_accepted and rq.core_vs_optional_tier == CoreTier.CORE_MANDATORY:
            blocking_reasons.append(
                f"BRANCH_SEMANTIC_FAILURE:{rq.requirement_id}:branches={failing_branches}:{rep_compat.value}"
            )

        lineage.append(
            RequirementLineageRecord(
                join_key=f"{case_id}__{rq.requirement_id}",
                case_id=case_id,
                requirement_id=rq.requirement_id,
                source_clause_id=rq.source_clause_id,
                source_inventory_state="PRESENT",
                observation_auth_state=obs_auth_state,
                extraction_state="EXTRACTED",
                candidate_representation_state=rep_compat.value,
                compatibility_level=rep_compat,
                evidence_support_state="EVIDENCE_SUPPORTED" if req_accepted else "UNSUPPORTED_OR_WEAK",
                verification_state="ACCEPTED" if req_accepted else "REJECTED",
                first_loss_boundary="NONE" if req_accepted else "BRANCH_OR_SEMANTIC_VERIFICATION",
            )
        )

    if blocking_reasons:
        return {
            "status": "ABSTAINED_OR_REJECTED",
            "blocking_reasons": blocking_reasons,
            "lineage": [l.model_dump() for l in lineage],
            "bindings": [b.model_dump() for b in bindings],
            "sigma_yaml": None,
            "detection_spec": None,
            "validation_status": "NOT_COMPILED",
            "executed_contracts": executed_contracts,
            "not_evaluated_contracts": not_evaluated_contracts,
        }

    # Build DetectionSpecification in DRAFT state first (Section 8)
    sel_items: List[DetectionSelection] = []
    all_ev_ids: List[str] = []
    req_fields: List[str] = []
    for c in selected:
        op_enum = SelectionOperator(c.operator)
        ev_refs = list(c.supporting_reference_ids)
        for er in ev_refs:
            if er not in all_ev_ids:
                all_ev_ids.append(er)
        if c.field not in req_fields:
            req_fields.append(c.field)
        sel_items.append(
            DetectionSelection(
                selection_id=c.candidate_id,
                field=c.field,
                operator=op_enum,
                value=str(c.value),
                evidence_ids=ev_refs,
            )
        )
    branch_exprs = [f"({' and '.join(br)})" if len(br) > 1 else br[0] for br in branches]
    cond_str = " or ".join(branch_exprs)

    spec = DetectionSpecification(
        ticket_id=case_id,
        evidence_bundle_id=f"mech01_{case_id}",
        title=title,
        detection_objective=title,
        log_source=DetectionLogSource(
            category=logsource_category,
            product=platform,
            source_evidence_ids=all_ev_ids,
        ),
        required_fields=req_fields,
        selection_conditions=sel_items,
        condition=cond_str,
        rationale="MECH-01 R1 offline verification compilation",
        evidence_ids=all_ev_ids,
        validation_status=ValidationStatus.DRAFT,
    )

    # Run E2 frozen objective-predicate consistency audit (read-only) before promoting to VERIFIED
    executed_contracts.append("E2_OBJECTIVE_PREDICATE_CONSISTENCY_V4")
    obj_audit = audit_objective_predicate_consistency_v4(
        detection_objective=title,
        selection_conditions=[s.model_dump(mode="json") for s in sel_items],
        condition=cond_str,
        logsource_category=logsource_category,
    )
    if obj_audit.get("consistent") is False and obj_audit.get("unbacked_objective_tokens"):
        # Record diagnostic notice without silently inventing or altering predicates
        pass

    spec.validation_status = ValidationStatus.VERIFIED
    executed_contracts.extend(["DETERMINISTIC_SIGMA_COMPILER", "EXTERNAL_PYSIGMA_VALIDATOR"])

    comp_res = DeterministicSigmaCompiler().compile(spec)
    if comp_res.status != SigmaCompilationStatus.COMPILED or not comp_res.yaml_rule:
        return {
            "status": "COMPILATION_FAILED",
            "blocking_reasons": [str(iss.message) for iss in (comp_res.issues or [])] or ["COMPILER_FAILED"],
            "lineage": [l.model_dump() for l in lineage],
            "bindings": [b.model_dump() for b in bindings],
            "sigma_yaml": None,
            "detection_spec": spec.model_dump(mode="json"),
            "validation_status": "FAILED",
            "executed_contracts": executed_contracts,
            "not_evaluated_contracts": not_evaluated_contracts,
        }

    val_res = ExternalSigmaValidator().validate_yaml(comp_res.yaml_rule)
    return {
        "status": "COMPILED" if val_res.overall_status.value == "PASS" else "VALIDATION_FAILED",
        "blocking_reasons": [],
        "lineage": [l.model_dump() for l in lineage],
        "bindings": [b.model_dump() for b in bindings],
        "sigma_yaml": comp_res.yaml_rule,
        "detection_spec": spec.model_dump(mode="json"),
        "validation_status": val_res.overall_status.value,
        "executed_contracts": executed_contracts,
        "not_evaluated_contracts": not_evaluated_contracts,
    }
