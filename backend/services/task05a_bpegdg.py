"""Task 05A: Behavior-Preserving Evidence-Grounded Detection Generation (BP-EGDG).

Isolated, additive prototype (version: task05_behavior_preserving_v1).
Zero LLM calls. Zero modifications to frozen E2, Task 04A-04B, or C0.
Zero case-ID-specific rules or benchmark-specific shortcuts.
"""

from __future__ import annotations

import hashlib
import itertools
import re
from typing import Any, Dict, List, Literal, Optional, Set, Tuple

from pydantic import BaseModel, Field

from backend.detection_spec.gsel_v2 import (
    ALLOWED_LOGSOURCE_FIELDS,
    BehavioralHypothesisCandidate,
    GselV2GroundingBundle,
    build_gsel_v2_behavioral_bundle,
)
from backend.services.task03g_evaluator import verify_task03g_c0
from backend.services.task03j_e_brgdg import extract_behavioral_requirements_v2

TASK05A_VERSION = "task05_behavior_preserving_v1"

ClaimRole = Literal[
    "ACTOR",
    "OBSERVABLE_ACTION",
    "ESSENTIAL_TARGET",
    "BEHAVIORAL_CONTEXT",
    "MANDATORY_QUALIFIER",
    "ALTERNATIVE_BRANCH",
    "OPTIONAL_DETAIL",
    "UNOBSERVABLE_INTENT",
    "UNSUPPORTED_CLAIM",
]

ProvenanceClass = Literal[
    "OBSERVED_SUPPORTED",
    "REFERENCE_GUIDANCE_SUPPORTED",
    "JOINTLY_SUPPORTED",
    "UNRESOLVED_OR_UNSUPPORTED",
]

FeasibilityStatus = Literal[
    "FULL_BEHAVIORAL_REPRESENTATION_FEASIBLE",
    "PARTIAL_BEHAVIORAL_REPRESENTATION_FEASIBLE",
    "INSUFFICIENT_EVIDENCE",
    "UNSUPPORTED_TELEMETRY",
    "UNSUPPORTED_LOGICAL_SCOPE",
    "SEARCH_LIMIT_REACHED",
    "UNRESOLVED",
]

_URL_SCHEME_RE = re.compile(r"\b(?:https?|ftp)://[^\s\"'<>]+|\b(?:https?|ftp)://", re.IGNORECASE)
_DIR_SEG_RE = re.compile(r"(?:[A-Za-z]:\\(?:[^\\/:*?\"<>|\r\n]+\\)+|\\(?:[A-Za-z0-9_.-]+\\)+)", re.IGNORECASE)
_INTENT_WORDS_RE = re.compile(r"\b(?:persistence|lateral movement|credential theft|exfiltration|evasion|malicious intent)\b", re.IGNORECASE)
_EXE_RE = re.compile(r"\b([A-Za-z0-9_.-]+\.(?:exe|dll|ps1|bat|vbs|hta|sct|msi|sys))\b", re.IGNORECASE)
_FLAG_RE = re.compile(r"(?:^|\s)(-[A-Za-z0-9_]{2,}|/[A-Za-z0-9_]{1,})\b")
_ALT_PAIR_RE = re.compile(r"\b([A-Za-z0-9_.\\/-]+)\s+or\s+([A-Za-z0-9_.\\/-]+)\b", re.IGNORECASE)

_CONTEXT_VERBS = ("add", "allow", "delete", "create", "modify", "download", "transfer", "decode")


class TypedBehavioralClaim(BaseModel):
    claim_id: str
    source_id: str
    source_span: str
    normalized_field: Optional[str] = None
    authorized_evidence_id: Optional[str] = None
    logsource_compatible: bool = True
    requirement_type: ClaimRole
    boolean_modality: Literal["GLOBAL_REQUIRED", "BRANCH_LOCAL_REQUIRED", "ALTERNATIVE_MEMBER", "OPTIONAL", "UNOBSERVABLE", "UNRESOLVED"]
    alternative_group_id: Optional[str] = None
    evidence_support_status: Literal["OBSERVED_ENTAILED", "UNOBSERVED_OR_UNSUPPORTED"]


class TypedBehavioralRepresentation(BaseModel):
    version: str = TASK05A_VERSION
    logsource_category: str
    claims: List[TypedBehavioralClaim] = Field(default_factory=list)
    alternative_groups: Dict[str, List[str]] = Field(default_factory=dict)
    reused_v2_requirement_ids: List[str] = Field(default_factory=list)


class AdmittedCandidateV3(BaseModel):
    candidate_id: str
    canonical_predicate_id: str
    logsource_category: str
    field: str
    operator: Literal["equals", "contains", "startswith", "endswith"]
    value: str
    observed_source_ref: Optional[str] = None
    reference_knowledge_id: Optional[str] = None
    provenance_class: ProvenanceClass
    admitted: bool
    rejection_reason: Optional[str] = None
    c0_v3g_compatible: bool = False


class ClaimPredicateMappingV3(BaseModel):
    claim_id: str
    evidence_id: Optional[str] = None
    candidate_id: Optional[str] = None
    canonical_predicate_id: Optional[str] = None
    operator: Optional[str] = None
    value: Optional[str] = None
    required_boolean_relationship: str
    support_classification: Literal[
        "EXACT_SUPPORT",
        "JUSTIFIED_GENERALIZED_SUPPORT",
        "PARTIAL_SUPPORT",
        "UNSUPPORTED",
        "UNRESOLVED",
    ]


def evaluate_operator_semantics_p60(
    *,
    observed_value: str,
    operator: str,
    expected_value: str,
) -> bool:
    """P60: Evaluate equals, contains, startswith, and endswith without stripping path boundaries."""
    obs = str(observed_value or "").lower()
    exp = str(expected_value or "").lower()
    if not exp:
        return False
    if operator == "equals":
        return obs == exp
    if operator == "contains":
        return exp in obs
    if operator == "startswith":
        return obs.startswith(exp)
    if operator == "endswith":
        return obs.endswith(exp)
    return False


def _find_obs_entailment(obs_facts: List[Dict[str, Any]], token: str, allowed_fields: Set[str]) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """Return (evidence_id, field, matched_value) if token is strictly entailed in an allowed field."""
    tok_low = token.lower().strip()
    if not tok_low:
        return None, None, None
    for obs in obs_facts:
        ev_id = str(obs.get("evidence_id") or "")
        nf = obs.get("normalized_fields") or {}
        for fld, raw_v in nf.items():
            if fld not in allowed_fields or raw_v is None:
                continue
            val_s = str(raw_v)
            if tok_low in val_s.lower():
                return ev_id, fld, val_s
    return None, None, None


def extract_typed_behavioral_claims_v3(
    *,
    ticket: Dict[str, Any],
    observed_facts: List[Dict[str, Any]],
) -> TypedBehavioralRepresentation:
    """Extract typed source-grounded behavioral claims (reusing v2 where compatible)."""
    case_id = str(ticket.get("case_id") or "unknown")
    logcat = str(ticket.get("logsource_category") or "").strip()
    allowed_fields = ALLOWED_LOGSOURCE_FIELDS.get(logcat, set())
    title = str(ticket.get("title") or "").strip()
    desc = str(ticket.get("description") or "").strip()
    combined = f"{title}. {desc}".strip()

    claims: List[TypedBehavioralClaim] = []
    alt_groups: Dict[str, List[str]] = {}
    seen_spans: Set[str] = set()
    idx = 0

    def next_cid() -> str:
        nonlocal idx
        idx += 1
        return f"CLM_{idx:02d}"

    # 0. Unsupported telemetry / empty observations check
    if not allowed_fields:
        claims.append(
            TypedBehavioralClaim(
                claim_id=next_cid(),
                source_id=case_id,
                source_span=logcat or "unknown",
                logsource_compatible=False,
                requirement_type="UNSUPPORTED_CLAIM",
                boolean_modality="UNRESOLVED",
                evidence_support_status="UNOBSERVED_OR_UNSUPPORTED",
            )
        )
        return TypedBehavioralRepresentation(logsource_category=logcat, claims=claims)

    # Reuse v2 extraction on same ticket/observed_facts to record reusable IDs
    v2_bundle_placeholder = GselV2GroundingBundle(
        logsource_category=logcat,
        observed_facts=observed_facts,
        reference_guidance=[],
        behavioral_hypotheses=[],
    )
    v2_reqs = extract_behavioral_requirements_v2(ticket=ticket, gsel_bundle=v2_bundle_placeholder)
    reused_ids = [r.requirement_id for r in v2_reqs.requirements]

    # 1. Explicit unobservable intent claims (never turned into fake CLI predicates)
    for m in _INTENT_WORDS_RE.finditer(combined):
        sp = m.group(0).strip()
        if sp.lower() in seen_spans:
            continue
        seen_spans.add(sp.lower())
        claims.append(
            TypedBehavioralClaim(
                claim_id=next_cid(),
                source_id=case_id,
                source_span=sp,
                requirement_type="UNOBSERVABLE_INTENT",
                boolean_modality="UNOBSERVABLE",
                evidence_support_status="UNOBSERVED_OR_UNSUPPORTED",
            )
        )

    # 2. Explicit ticket disjunctions ("X or Y") -> only become ALTERNATIVE_BRANCH if both sides are distinct
    alt_tokens: Set[str] = set()
    for m in _ALT_PAIR_RE.finditer(combined):
        left, right = m.group(1).strip(), m.group(2).strip()
        if left.lower() == right.lower():
            continue
        # Only treat as alternative if both look like executables, flags, or paths
        if any(ch in left for ch in (".", "-", "/", "\\")) and any(ch in right for ch in (".", "-", "/", "\\")):
            gid = f"ALT_{len(alt_groups) + 1:02d}"
            members: List[str] = []
            for sp in (left, right):
                seen_spans.add(sp.lower())
                alt_tokens.add(sp.lower())
                ev_id, fld, _ = _find_obs_entailment(observed_facts, sp, allowed_fields)
                cid = next_cid()
                members.append(cid)
                claims.append(
                    TypedBehavioralClaim(
                        claim_id=cid,
                        source_id=case_id,
                        source_span=sp,
                        normalized_field=fld,
                        authorized_evidence_id=ev_id,
                        logsource_compatible=bool(fld in allowed_fields) if fld else True,
                        requirement_type="ALTERNATIVE_BRANCH",
                        boolean_modality="ALTERNATIVE_MEMBER",
                        alternative_group_id=gid,
                        evidence_support_status="OBSERVED_ENTAILED" if ev_id else "UNOBSERVED_OR_UNSUPPORTED",
                    )
                )
            alt_groups[gid] = members

    # 3. Multi-observation actor variants (different Image executables across distinct observations -> ALTERNATIVE_BRANCH)
    obs_images: List[Tuple[str, str]] = []
    for o in observed_facts:
        nf = o.get("normalized_fields") or {}
        if "Image" in allowed_fields and nf.get("Image"):
            exe = str(nf["Image"]).replace("/", "\\").split("\\")[-1]
            obs_images.append((str(o.get("evidence_id") or ""), exe))
    distinct_exes = []
    for ev_id, exe in obs_images:
        if exe.lower() not in {x.lower() for _, x in distinct_exes}:
            distinct_exes.append((ev_id, exe))
    if len(distinct_exes) > 1:
        gid = f"ALT_{len(alt_groups) + 1:02d}"
        members = []
        for ev_id, exe in distinct_exes:
            seen_spans.add(exe.lower())
            cid = next_cid()
            members.append(cid)
            claims.append(
                TypedBehavioralClaim(
                    claim_id=cid,
                    source_id=case_id,
                    source_span=exe,
                    normalized_field="Image",
                    authorized_evidence_id=ev_id,
                    logsource_compatible=True,
                    requirement_type="ALTERNATIVE_BRANCH",
                    boolean_modality="ALTERNATIVE_MEMBER",
                    alternative_group_id=gid,
                    evidence_support_status="OBSERVED_ENTAILED",
                )
            )
        alt_groups[gid] = members

    # 4. Executables in ticket (ACTOR if Image, else ESSENTIAL_TARGET)
    for m in _EXE_RE.finditer(combined):
        sp = m.group(1).strip()
        if sp.lower() in seen_spans:
            continue
        seen_spans.add(sp.lower())
        ev_id, fld, _ = _find_obs_entailment(observed_facts, sp, allowed_fields)
        role: ClaimRole = "ACTOR" if fld == "Image" else "ESSENTIAL_TARGET"
        claims.append(
            TypedBehavioralClaim(
                claim_id=next_cid(),
                source_id=case_id,
                source_span=sp,
                normalized_field=fld,
                authorized_evidence_id=ev_id,
                logsource_compatible=True,
                requirement_type=role,
                boolean_modality="GLOBAL_REQUIRED" if ev_id else "UNRESOLVED",
                evidence_support_status="OBSERVED_ENTAILED" if ev_id else "UNOBSERVED_OR_UNSUPPORTED",
            )
        )

    # 5. CLI switches (-flag / /flag)
    for m in _FLAG_RE.finditer(combined):
        sp = m.group(1).strip()
        if sp.lower() in seen_spans or len(sp) < 2:
            continue
        seen_spans.add(sp.lower())
        ev_id, fld, _ = _find_obs_entailment(observed_facts, sp, allowed_fields)
        claims.append(
            TypedBehavioralClaim(
                claim_id=next_cid(),
                source_id=case_id,
                source_span=sp,
                normalized_field=fld,
                authorized_evidence_id=ev_id,
                logsource_compatible=True,
                requirement_type="OBSERVABLE_ACTION",
                boolean_modality="GLOBAL_REQUIRED" if ev_id else "UNRESOLVED",
                evidence_support_status="OBSERVED_ENTAILED" if ev_id else "UNOBSERVED_OR_UNSUPPORTED",
            )
        )

    # 6. URL schemes & Directory qualifiers (MANDATORY_QUALIFIER / BEHAVIORAL_CONTEXT)
    for m in _URL_SCHEME_RE.finditer(combined):
        sp = m.group(0).strip()
        if sp.lower() in seen_spans:
            continue
        seen_spans.add(sp.lower())
        ev_id, fld, _ = _find_obs_entailment(observed_facts, sp, allowed_fields)
        claims.append(
            TypedBehavioralClaim(
                claim_id=next_cid(),
                source_id=case_id,
                source_span=sp,
                normalized_field=fld,
                authorized_evidence_id=ev_id,
                logsource_compatible=True,
                requirement_type="MANDATORY_QUALIFIER",
                boolean_modality="GLOBAL_REQUIRED" if ev_id else "UNRESOLVED",
                evidence_support_status="OBSERVED_ENTAILED" if ev_id else "UNOBSERVED_OR_UNSUPPORTED",
            )
        )

    for m in _DIR_SEG_RE.finditer(combined):
        sp = m.group(0).strip()
        if sp.lower() in seen_spans:
            continue
        seen_spans.add(sp.lower())
        ev_id, fld, _ = _find_obs_entailment(observed_facts, sp, allowed_fields)
        claims.append(
            TypedBehavioralClaim(
                claim_id=next_cid(),
                source_id=case_id,
                source_span=sp,
                normalized_field=fld,
                authorized_evidence_id=ev_id,
                logsource_compatible=True,
                requirement_type="BEHAVIORAL_CONTEXT",
                boolean_modality="GLOBAL_REQUIRED" if ev_id else "UNRESOLVED",
                evidence_support_status="OBSERVED_ENTAILED" if ev_id else "UNOBSERVED_OR_UNSUPPORTED",
            )
        )

    # 7. Ticket action verbs entailed in CommandLine
    for verb in _CONTEXT_VERBS:
        if re.search(rf"\b{verb}\b", combined, re.IGNORECASE) and verb not in seen_spans:
            ev_id, fld, _ = _find_obs_entailment(observed_facts, verb, allowed_fields)
            if ev_id and fld == "CommandLine":
                seen_spans.add(verb)
                claims.append(
                    TypedBehavioralClaim(
                        claim_id=next_cid(),
                        source_id=case_id,
                        source_span=verb,
                        normalized_field=fld,
                        authorized_evidence_id=ev_id,
                        logsource_compatible=True,
                        requirement_type="OBSERVABLE_ACTION",
                        boolean_modality="GLOBAL_REQUIRED",
                        evidence_support_status="OBSERVED_ENTAILED",
                    )
                )

    return TypedBehavioralRepresentation(
        logsource_category=logcat,
        claims=claims,
        alternative_groups=alt_groups,
        reused_v2_requirement_ids=reused_ids,
    )


def admit_evidence_grounded_candidates_v3(
    *,
    ticket: Dict[str, Any],
    rep: TypedBehavioralRepresentation,
    observed_facts: List[Dict[str, Any]],
    reference_records: List[Dict[str, Any]],
) -> List[AdmittedCandidateV3]:
    """Build and admit candidates with explicit provenance & strict C0 non-bypass."""
    logcat = rep.logsource_category
    allowed_fields = ALLOWED_LOGSOURCE_FIELDS.get(logcat, set())
    title = str(ticket.get("title") or "")
    desc = str(ticket.get("description") or "")

    # 1. Reuse GselV2 for reference-corroborated (jointly supported) candidates
    gsel_v2 = build_gsel_v2_behavioral_bundle(
        logsource_category=logcat,
        detection_objective=f"{title}. {desc}".strip(),
        observed_records=observed_facts,
        reference_records=reference_records,
    )
    admitted: List[AdmittedCandidateV3] = []
    seen_pids: Set[str] = set()

    for h in gsel_v2.behavioral_hypotheses:
        pid = f"{h.logsource_category}:{h.field}:{h.operator}:{h.value}"
        if pid in seen_pids:
            continue
        seen_pids.add(pid)
        admitted.append(
            AdmittedCandidateV3(
                candidate_id=h.candidate_id,
                canonical_predicate_id=pid,
                logsource_category=h.logsource_category,
                field=h.field,
                operator=h.operator,  # type: ignore[arg-type]
                value=h.value,
                observed_source_ref=h.observed_source_ref,
                reference_knowledge_id=h.reference_knowledge_id,
                provenance_class="JOINTLY_SUPPORTED",
                admitted=True,
                c0_v3g_compatible=True,
            )
        )

    # 2. Admit OBSERVED_SUPPORTED candidates ONLY for extracted claims meeting all 5 criteria
    for cl in rep.claims:
        if cl.requirement_type in ("UNOBSERVABLE_INTENT", "UNSUPPORTED_CLAIM"):
            continue
        if cl.evidence_support_status != "OBSERVED_ENTAILED" or not cl.authorized_evidence_id or not cl.normalized_field:
            continue
        fld = cl.normalized_field
        if fld not in allowed_fields:
            admitted.append(
                AdmittedCandidateV3(
                    candidate_id=f"rej_{cl.claim_id}",
                    canonical_predicate_id=f"{logcat}:{fld}:invalid:{cl.source_span}",
                    logsource_category=logcat,
                    field=fld,
                    operator="contains",
                    value=cl.source_span,
                    observed_source_ref=cl.authorized_evidence_id,
                    provenance_class="UNRESOLVED_OR_UNSUPPORTED",
                    admitted=False,
                    rejection_reason="INCOMPATIBLE_LOGSOURCE_FIELD",
                    c0_v3g_compatible=False,
                )
            )
            continue

        op: Literal["equals", "contains", "startswith", "endswith"] = "endswith" if fld == "Image" else "contains"
        val = f"\\{cl.source_span}" if (fld == "Image" and not cl.source_span.startswith("\\")) else cl.source_span
        pid = f"{logcat}:{fld}:{op}:{val}"
        if pid in seen_pids:
            continue
        # Verify operator semantics strictly against observed value (P60)
        obs_obj = next((o for o in observed_facts if o.get("evidence_id") == cl.authorized_evidence_id), None)
        obs_val = str(((obs_obj or {}).get("normalized_fields") or {}).get(fld) or "")
        if not evaluate_operator_semantics_p60(observed_value=obs_val, operator=op, expected_value=val):
            admitted.append(
                AdmittedCandidateV3(
                    candidate_id=f"rej_{cl.claim_id}",
                    canonical_predicate_id=pid,
                    logsource_category=logcat,
                    field=fld,
                    operator=op,
                    value=val,
                    observed_source_ref=cl.authorized_evidence_id,
                    provenance_class="UNRESOLVED_OR_UNSUPPORTED",
                    admitted=False,
                    rejection_reason="OPERATOR_SEMANTICS_NOT_ENTAILED",
                    c0_v3g_compatible=False,
                )
            )
            continue

        seen_pids.add(pid)
        cid = "obs_" + hashlib.sha256(pid.lower().encode("utf-8")).hexdigest()[:10]
        admitted.append(
            AdmittedCandidateV3(
                candidate_id=cid,
                canonical_predicate_id=pid,
                logsource_category=logcat,
                field=fld,
                operator=op,
                value=val,
                observed_source_ref=cl.authorized_evidence_id,
                reference_knowledge_id=None,
                provenance_class="OBSERVED_SUPPORTED",
                admitted=True,
                c0_v3g_compatible=False,  # Blocker documented: existing C0 requires reference_knowledge_id in ref_ids
            )
        )

    # 3. Record reference-only claims explicitly as NOT admitted as observed facts
    for ref in reference_records:
        rid = str(ref.get("evidence_id") or "")
        rtxt = str(ref.get("canonical_text") or ref.get("description") or "")
        for m in _EXE_RE.finditer(rtxt):
            tok = m.group(1)
            ev_id, _, _ = _find_obs_entailment(observed_facts, tok, allowed_fields)
            if not ev_id:
                pid = f"{logcat}:Image:endswith:\\{tok}"
                if pid not in seen_pids:
                    seen_pids.add(pid)
                    admitted.append(
                        AdmittedCandidateV3(
                            candidate_id=f"refonly_{hashlib.sha256(pid.encode()).hexdigest()[:8]}",
                            canonical_predicate_id=pid,
                            logsource_category=logcat,
                            field="Image",
                            operator="endswith",
                            value=f"\\{tok}",
                            observed_source_ref=None,
                            reference_knowledge_id=rid,
                            provenance_class="REFERENCE_GUIDANCE_SUPPORTED",
                            admitted=False,
                            rejection_reason="REFERENCE_GUIDANCE_WITHOUT_OBSERVED_INCIDENT_FACT",
                            c0_v3g_compatible=False,
                        )
                    )
    return admitted


def map_claims_to_predicates_v3(
    *,
    rep: TypedBehavioralRepresentation,
    candidates: List[AdmittedCandidateV3],
) -> List[ClaimPredicateMappingV3]:
    """Map behavioral claims to admitted predicates without loose composite collapse."""
    mappings: List[ClaimPredicateMappingV3] = []
    admitted_cands = [c for c in candidates if c.admitted]

    for cl in rep.claims:
        if cl.requirement_type in ("UNOBSERVABLE_INTENT", "UNSUPPORTED_CLAIM"):
            mappings.append(
                ClaimPredicateMappingV3(
                    claim_id=cl.claim_id,
                    required_boolean_relationship=cl.boolean_modality,
                    support_classification="UNSUPPORTED" if cl.requirement_type == "UNSUPPORTED_CLAIM" else "UNRESOLVED",
                )
            )
            continue

        matched = [
            c for c in admitted_cands
            if (cl.authorized_evidence_id is None or c.observed_source_ref == cl.authorized_evidence_id)
            and cl.source_span.lower() in c.value.lower()
        ]
        if not matched:
            mappings.append(
                ClaimPredicateMappingV3(
                    claim_id=cl.claim_id,
                    evidence_id=cl.authorized_evidence_id,
                    required_boolean_relationship=cl.boolean_modality,
                    support_classification="UNSUPPORTED" if cl.evidence_support_status == "UNOBSERVED_OR_UNSUPPORTED" else "UNRESOLVED",
                )
            )
            continue

        c = matched[0]
        sup = "EXACT_SUPPORT" if cl.source_span.lower() == c.value.lstrip("\\").lower() else "JUSTIFIED_GENERALIZED_SUPPORT"
        mappings.append(
            ClaimPredicateMappingV3(
                claim_id=cl.claim_id,
                evidence_id=cl.authorized_evidence_id,
                candidate_id=c.candidate_id,
                canonical_predicate_id=c.canonical_predicate_id,
                operator=c.operator,
                value=c.value,
                required_boolean_relationship=cl.boolean_modality,
                support_classification=sup,
            )
        )
    return mappings


def assess_task05a_feasibility(
    *,
    rep: TypedBehavioralRepresentation,
    candidates: List[AdmittedCandidateV3],
    mappings: List[ClaimPredicateMappingV3],
    max_search_branches: int = 16,
) -> Dict[str, Any]:
    """Branch-aware coverage feasibility assessment (Section 7)."""
    if not ALLOWED_LOGSOURCE_FIELDS.get(rep.logsource_category):
        return {"feasibility_status": "UNSUPPORTED_TELEMETRY", "witness_branches": []}

    essential = [
        c for c in rep.claims
        if c.boolean_modality in ("GLOBAL_REQUIRED", "BRANCH_LOCAL_REQUIRED", "ALTERNATIVE_MEMBER", "UNRESOLVED")
        and c.requirement_type != "UNOBSERVABLE_INTENT"
    ]
    if not essential or not any(c.admitted for c in candidates):
        return {"feasibility_status": "INSUFFICIENT_EVIDENCE", "witness_branches": []}

    map_by_cid = {m.claim_id: m for m in mappings}
    global_claims = [c for c in essential if c.boolean_modality == "GLOBAL_REQUIRED"]
    unresolved_claims = [c for c in essential if c.boolean_modality == "UNRESOLVED"]

    global_cids: List[str] = []
    missing_global: List[str] = []
    for gc in global_claims:
        m = map_by_cid.get(gc.claim_id)
        if m and m.candidate_id and m.support_classification in ("EXACT_SUPPORT", "JUSTIFIED_GENERALIZED_SUPPORT"):
            if m.candidate_id not in global_cids:
                global_cids.append(m.candidate_id)
        else:
            missing_global.append(gc.claim_id)

    alt_choices: List[List[str]] = []
    missing_alts: List[str] = []
    for gid, member_ids in rep.alternative_groups.items():
        opts = [
            map_by_cid[mid].candidate_id
            for mid in member_ids
            if mid in map_by_cid and map_by_cid[mid].candidate_id
        ]
        if not opts:
            missing_alts.append(gid)
        else:
            alt_choices.append(opts)

    if not global_cids and not alt_choices:
        return {"feasibility_status": "INSUFFICIENT_EVIDENCE", "witness_branches": []}

    total_combos = 1
    for opts in alt_choices:
        total_combos *= len(opts)
    if total_combos > max_search_branches:
        return {
            "feasibility_status": "SEARCH_LIMIT_REACHED",
            "witness_branches": [],
            "total_combinations": total_combos,
            "max_search_branches": max_search_branches,
        }

    witness_branches: List[List[str]] = []
    for combo in (itertools.product(*alt_choices) if alt_choices else [()]):
        br = list(global_cids)
        for cid in combo:
            if cid and cid not in br:
                br.append(cid)
        if br:
            witness_branches.append(br)

    if missing_global or missing_alts or unresolved_claims:
        return {
            "feasibility_status": "PARTIAL_BEHAVIORAL_REPRESENTATION_FEASIBLE",
            "witness_branches": witness_branches,
            "missing_global_claims": missing_global,
            "missing_alt_groups": missing_alts,
            "unresolved_claims": [c.claim_id for c in unresolved_claims],
        }

    return {
        "feasibility_status": "FULL_BEHAVIORAL_REPRESENTATION_FEASIBLE",
        "witness_branches": witness_branches,
        "missing_global_claims": [],
        "missing_alt_groups": [],
        "unresolved_claims": [],
    }
