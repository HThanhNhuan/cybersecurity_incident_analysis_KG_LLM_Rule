"""Task 05A.1: BP-EGDG Correctness Closure & Verified Generation (task05_behavior_preserving_v1_1).

Isolated, additive implementation addressing P63-P69 without modifying any
frozen E2, Task 04A-04B, Task 05A, or legacy C0/verifier files.
Zero LLM inference. Zero benchmark-specific rules or case IDs.
"""

from __future__ import annotations

import hashlib
import itertools
import json
import re
from typing import Any, Dict, List, Literal, Optional, Set, Tuple

from pydantic import BaseModel, Field

from backend.detection_spec.context_models import (
    ContextEvidenceItem,
    ContextTicketSummary,
    DetectionGenerationContext,
)
from backend.detection_spec.detection_spec_models import DetectionSpecification
from backend.rule_generation.sigma_compiler import DeterministicSigmaCompiler
from backend.rule_generation.sigma_models import SigmaCompilationStatus
from backend.detection_spec.gsel_v2 import (
    ALLOWED_LOGSOURCE_FIELDS,
    GselV2GroundingBundle,
    build_gsel_v2_behavioral_bundle,
)
from backend.rule_validation.pysigma_adapter import PySigmaAdapter
from backend.detection_spec.task01_semantic_refinement import _canonical_predicate_key
from backend.detection_spec.typed_predicate_grounding_c0_v2 import _ast_to_dnf, parse_condition
from backend.services.task03g_evaluator import _build_val_ctx, verify_task03g_c0
from backend.services.task03j_e_brgdg import extract_behavioral_requirements_v2
from backend.services.task05a_bpegdg import (
    ClaimRole,
    ProvenanceClass,
    evaluate_operator_semantics_p60,
)

TASK05A1_VERSION = "task05_behavior_preserving_v1_1"

SINGLE_VALUED_FIELDS: Set[str] = {
    "Image",
    "ParentImage",
    "CommandLine",
    "ParentCommandLine",
    "TargetObject",
    "TargetFilename",
    "QueryName",
    "DestinationIp",
    "DestinationPort",
}

ROLE_ALLOWED_FIELDS: Dict[str, Set[str]] = {
    "ACTOR": {"Image", "ParentImage"},
    "OBSERVABLE_ACTION": {"CommandLine", "ParentCommandLine", "TargetObject", "TargetFilename"},
    "ESSENTIAL_TARGET": {"TargetObject", "TargetFilename", "CommandLine", "QueryName"},
    "BEHAVIORAL_CONTEXT": {"CommandLine", "TargetObject", "TargetFilename", "ParentImage", "QueryName"},
    "MANDATORY_QUALIFIER": {"CommandLine", "TargetObject", "TargetFilename", "QueryName", "Image"},
    "ALTERNATIVE_BRANCH": {"Image", "CommandLine", "TargetObject", "TargetFilename", "QueryName"},
    "OPTIONAL_DETAIL": {"CommandLine", "TargetObject", "TargetFilename"},
}

FeasibilityStatusV31 = Literal[
    "FULL_BEHAVIORAL_REPRESENTATION_FEASIBLE",
    "PARTIAL_BEHAVIORAL_REPRESENTATION_FEASIBLE",
    "INSUFFICIENT_EVIDENCE",
    "UNSUPPORTED_TELEMETRY",
    "UNSUPPORTED_LOGICAL_SCOPE",
    "LOGICALLY_INFEASIBLE",
    "SEARCH_LIMIT_REACHED",
    "UNRESOLVED",
]

AltCoveragePolicy = Literal[
    "ALL_MEMBERS_REQUIRED",
    "AT_LEAST_ONE_REQUIRED",
    "OPTIONAL",
    "UNRESOLVED",
]

_URL_RE = re.compile(r"\b(?:https?|ftp)://[^\s\"'<>]+|\b(?:https?|ftp)://", re.IGNORECASE)
_DIR_RE = re.compile(r"(?:[A-Za-z]:\\(?:[^\\/:*?\"<>|\r\n]+\\)+|\\(?:[A-Za-z0-9_.-]+\\)+)", re.IGNORECASE)
_INTENT_RE = re.compile(r"\b(?:persistence|lateral movement|credential theft|exfiltration|evasion|malicious intent)\b", re.IGNORECASE)
_EXE_RE = re.compile(r"\b([A-Za-z0-9_.-]+\.(?:exe|dll|ps1|bat|vbs|hta|sct|msi|sys))\b", re.IGNORECASE)
_FLAG_RE = re.compile(r"(?:^|\s)(-[A-Za-z0-9_]{2,}|/[A-Za-z0-9_]{1,})\b")
_ALT_OR_RE = re.compile(r"\b([A-Za-z0-9_.\\/-]+)\s+or\s+([A-Za-z0-9_.\\/-]+)\b", re.IGNORECASE)
_VERBS = ("add", "allow", "delete", "create", "modify", "download", "transfer", "decode")


class TypedClaimV31(BaseModel):
    claim_id: str
    source_id: str
    source_span: str
    normalized_field: Optional[str] = None
    authorized_evidence_id: Optional[str] = None
    logsource_category: str
    logsource_compatible: bool = True
    requirement_type: ClaimRole
    boolean_modality: Literal[
        "GLOBAL_REQUIRED",
        "BRANCH_LOCAL_REQUIRED",
        "ALTERNATIVE_MEMBER",
        "OPTIONAL",
        "UNOBSERVABLE",
        "UNRESOLVED",
    ]
    alternative_group_id: Optional[str] = None
    evidence_support_status: Literal["OBSERVED_ENTAILED", "UNOBSERVED_OR_UNSUPPORTED"]


class AlternativeGroupV31(BaseModel):
    group_id: str
    member_claim_ids: List[str]
    coverage_policy: AltCoveragePolicy = "ALL_MEMBERS_REQUIRED"


class BehavioralRepresentationV31(BaseModel):
    version: str = TASK05A1_VERSION
    logsource_category: str
    claims: List[TypedClaimV31] = Field(default_factory=list)
    alternative_groups: Dict[str, AlternativeGroupV31] = Field(default_factory=dict)
    reused_v2_requirements: List[Dict[str, Any]] = Field(default_factory=list)


class CandidateV31(BaseModel):
    candidate_id: str
    canonical_predicate_id: str
    logsource_category: str
    field: str
    operator: Literal["equals", "contains", "startswith", "endswith"]
    value: str
    observed_source_ref: Optional[str] = None
    reference_knowledge_id: Optional[str] = None
    provenance_class: ProvenanceClass
    claim_ids: List[str] = Field(default_factory=list)
    admitted: bool = False
    rejection_reason: Optional[str] = None


class TypedClaimMappingV31(BaseModel):
    claim_id: str
    requirement_type: ClaimRole
    evidence_id: Optional[str] = None
    candidate_ids: List[str] = Field(default_factory=list)
    canonical_predicate_ids: List[str] = Field(default_factory=list)
    required_boolean_relationship: str
    support_classification: Literal[
        "EXACT_SUPPORT",
        "JUSTIFIED_GENERALIZED_SUPPORT",
        "PARTIAL_SUPPORT",
        "UNSUPPORTED",
        "UNRESOLVED",
    ]


class BranchWitnessV31(BaseModel):
    branch_id: str
    evidence_ids: List[str]
    candidate_ids: List[str]
    global_claim_ids: List[str]
    branch_local_claim_ids: List[str]
    alt_member_claim_ids: List[str]
    satisfiable: bool
    satisfiability_errors: List[str] = Field(default_factory=list)


def _find_obs_matches(
    obs_facts: List[Dict[str, Any]],
    token: str,
    allowed_fields: Set[str],
    preferred_fields: Optional[Set[str]] = None,
) -> List[Tuple[str, str, str]]:
    """Return all (evidence_id, field, value) strictly matching token without stripping boundaries."""
    tok_low = token.lower().strip()
    hits: List[Tuple[str, str, str]] = []
    if not tok_low:
        return hits
    for obs in obs_facts:
        ev_id = str(obs.get("evidence_id") or "")
        nf = obs.get("normalized_fields") or {}
        for fld, raw_v in nf.items():
            if fld not in allowed_fields or raw_v is None:
                continue
            if preferred_fields and fld not in preferred_fields:
                continue
            val_s = str(raw_v)
            if tok_low in val_s.lower():
                hits.append((ev_id, fld, val_s))
    return hits


def extract_typed_behavioral_claims_v31(
    *,
    ticket: Dict[str, Any],
    observed_facts: List[Dict[str, Any]],
    branch_local_specs: Optional[List[Dict[str, Any]]] = None,
) -> BehavioralRepresentationV31:
    """P68: Typed extraction preserving full v2 requirements, field provenance, and branch-local claims."""
    case_id = str(ticket.get("case_id") or "unknown")
    logcat = str(ticket.get("logsource_category") or "").strip()
    allowed_fields = ALLOWED_LOGSOURCE_FIELDS.get(logcat, set())
    title = str(ticket.get("title") or "").strip()
    desc = str(ticket.get("description") or "").strip()
    combined = f"{title}. {desc}".strip()

    if not allowed_fields:
        return BehavioralRepresentationV31(
            logsource_category=logcat,
            claims=[
                TypedClaimV31(
                    claim_id="CLM_01",
                    source_id=case_id,
                    source_span=logcat or "unknown",
                    logsource_category=logcat,
                    logsource_compatible=False,
                    requirement_type="UNSUPPORTED_CLAIM",
                    boolean_modality="UNRESOLVED",
                    evidence_support_status="UNOBSERVED_OR_UNSUPPORTED",
                )
            ],
        )

    v2_bundle = extract_behavioral_requirements_v2(
        ticket=ticket,
        gsel_bundle=GselV2GroundingBundle(
            logsource_category=logcat,
            observed_facts=observed_facts,
            reference_guidance=[],
            behavioral_hypotheses=[],
        ),
    )
    reused_v2 = [r.model_dump() for r in v2_bundle.requirements]

    claims: List[TypedClaimV31] = []
    alt_groups: Dict[str, AlternativeGroupV31] = {}
    seen_spans: Set[str] = set()
    idx = 0

    def next_id() -> str:
        nonlocal idx
        idx += 1
        return f"CLM_{idx:02d}"

    # 1. Explicit branch-local specs (when provided by structured upstream annotations)
    for bl in (branch_local_specs or []):
        sp = str(bl.get("source_span") or "").strip()
        ev_id = str(bl.get("evidence_id") or "").strip() or None
        fld = str(bl.get("field") or "").strip() or None
        role: ClaimRole = bl.get("requirement_type", "BEHAVIORAL_CONTEXT")
        if sp:
            seen_spans.add(sp.lower())
            hits = _find_obs_matches(
                [o for o in observed_facts if not ev_id or o.get("evidence_id") == ev_id],
                sp,
                allowed_fields,
                {fld} if fld else None,
            )
            claims.append(
                TypedClaimV31(
                    claim_id=next_id(),
                    source_id=case_id,
                    source_span=sp,
                    normalized_field=hits[0][1] if hits else fld,
                    authorized_evidence_id=hits[0][0] if hits else ev_id,
                    logsource_category=logcat,
                    logsource_compatible=True,
                    requirement_type=role,
                    boolean_modality="BRANCH_LOCAL_REQUIRED",
                    evidence_support_status="OBSERVED_ENTAILED" if hits else "UNOBSERVED_OR_UNSUPPORTED",
                )
            )

    # 2. Unobservable intent
    for m in _INTENT_RE.finditer(combined):
        sp = m.group(0).strip()
        if sp.lower() in seen_spans:
            continue
        seen_spans.add(sp.lower())
        claims.append(
            TypedClaimV31(
                claim_id=next_id(),
                source_id=case_id,
                source_span=sp,
                logsource_category=logcat,
                requirement_type="UNOBSERVABLE_INTENT",
                boolean_modality="UNOBSERVABLE",
                evidence_support_status="UNOBSERVED_OR_UNSUPPORTED",
            )
        )

    # 3. Explicit ticket disjunctions ("X or Y") -> ALL_MEMBERS_REQUIRED
    for m in _ALT_OR_RE.finditer(combined):
        left, right = m.group(1).strip(), m.group(2).strip()
        if left.lower() == right.lower():
            continue
        if any(ch in left for ch in (".", "-", "/", "\\")) and any(ch in right for ch in (".", "-", "/", "\\")):
            gid = f"ALT_{len(alt_groups) + 1:02d}"
            members: List[str] = []
            for sp in (left, right):
                seen_spans.add(sp.lower())
                hits = _find_obs_matches(observed_facts, sp, allowed_fields)
                cid = next_id()
                members.append(cid)
                claims.append(
                    TypedClaimV31(
                        claim_id=cid,
                        source_id=case_id,
                        source_span=sp,
                        normalized_field=hits[0][1] if hits else None,
                        authorized_evidence_id=hits[0][0] if hits else None,
                        logsource_category=logcat,
                        requirement_type="ALTERNATIVE_BRANCH",
                        boolean_modality="ALTERNATIVE_MEMBER",
                        alternative_group_id=gid,
                        evidence_support_status="OBSERVED_ENTAILED" if hits else "UNOBSERVED_OR_UNSUPPORTED",
                    )
                )
            alt_groups[gid] = AlternativeGroupV31(
                group_id=gid, member_claim_ids=members, coverage_policy="ALL_MEMBERS_REQUIRED"
            )

    # 4. Multi-observation distinct actors (only when multiple observations have different Image executables AND ticket doesn't forbid)
    obs_exes: List[Tuple[str, str]] = []
    for o in observed_facts:
        nf = o.get("normalized_fields") or {}
        if "Image" in allowed_fields and nf.get("Image"):
            exe = str(nf["Image"]).replace("/", "\\").split("\\")[-1]
            if exe.lower() not in {x.lower() for _, x in obs_exes}:
                obs_exes.append((str(o.get("evidence_id") or ""), exe))
    if len(obs_exes) > 1:
        # Only treat as alternative actors if ticket mentions generic category or at least one of the binaries
        if any(exe.lower() in combined.lower() for _, exe in obs_exes) or "script" in combined.lower():
            gid = f"ALT_{len(alt_groups) + 1:02d}"
            members = []
            for ev_id, exe in obs_exes:
                seen_spans.add(exe.lower())
                cid = next_id()
                members.append(cid)
                claims.append(
                    TypedClaimV31(
                        claim_id=cid,
                        source_id=case_id,
                        source_span=exe,
                        normalized_field="Image",
                        authorized_evidence_id=ev_id,
                        logsource_category=logcat,
                        requirement_type="ALTERNATIVE_BRANCH",
                        boolean_modality="ALTERNATIVE_MEMBER",
                        alternative_group_id=gid,
                        evidence_support_status="OBSERVED_ENTAILED",
                    )
                )
            alt_groups[gid] = AlternativeGroupV31(
                group_id=gid, member_claim_ids=members, coverage_policy="ALL_MEMBERS_REQUIRED"
            )

    # 5. Executables: ACTOR only if entailed in Image, else ESSENTIAL_TARGET
    for m in _EXE_RE.finditer(combined):
        sp = m.group(1).strip()
        if sp.lower() in seen_spans:
            continue
        seen_spans.add(sp.lower())
        img_hits = _find_obs_matches(observed_facts, sp, allowed_fields, {"Image", "ParentImage"})
        if img_hits:
            claims.append(
                TypedClaimV31(
                    claim_id=next_id(),
                    source_id=case_id,
                    source_span=sp,
                    normalized_field=img_hits[0][1],
                    authorized_evidence_id=img_hits[0][0],
                    logsource_category=logcat,
                    requirement_type="ACTOR",
                    boolean_modality="GLOBAL_REQUIRED",
                    evidence_support_status="OBSERVED_ENTAILED",
                )
            )
        else:
            other_hits = _find_obs_matches(observed_facts, sp, allowed_fields)
            claims.append(
                TypedClaimV31(
                    claim_id=next_id(),
                    source_id=case_id,
                    source_span=sp,
                    normalized_field=other_hits[0][1] if other_hits else None,
                    authorized_evidence_id=other_hits[0][0] if other_hits else None,
                    logsource_category=logcat,
                    requirement_type="ESSENTIAL_TARGET",
                    boolean_modality="GLOBAL_REQUIRED" if other_hits else "UNRESOLVED",
                    evidence_support_status="OBSERVED_ENTAILED" if other_hits else "UNOBSERVED_OR_UNSUPPORTED",
                )
            )

    # 6. CLI flags, URL schemes, Directories, and action verbs
    for regex, role in (
        (_FLAG_RE, "OBSERVABLE_ACTION"),
        (_URL_RE, "MANDATORY_QUALIFIER"),
        (_DIR_RE, "BEHAVIORAL_CONTEXT"),
    ):
        for m in regex.finditer(combined):
            sp = (m.group(1) if regex is _FLAG_RE else m.group(0)).strip().rstrip(".,;:!?)")
            if sp.lower() in seen_spans or len(sp) < 2:
                continue
            seen_spans.add(sp.lower())
            hits = _find_obs_matches(observed_facts, sp, allowed_fields)
            claims.append(
                TypedClaimV31(
                    claim_id=next_id(),
                    source_id=case_id,
                    source_span=sp,
                    normalized_field=hits[0][1] if hits else None,
                    authorized_evidence_id=hits[0][0] if hits else None,
                    logsource_category=logcat,
                    requirement_type=role,  # type: ignore[arg-type]
                    boolean_modality="GLOBAL_REQUIRED" if hits else "UNRESOLVED",
                    evidence_support_status="OBSERVED_ENTAILED" if hits else "UNOBSERVED_OR_UNSUPPORTED",
                )
            )

    for verb in _VERBS:
        if re.search(rf"\b{verb}\b", combined, re.IGNORECASE) and verb not in seen_spans:
            hits = _find_obs_matches(observed_facts, verb, allowed_fields, {"CommandLine"})
            if hits:
                seen_spans.add(verb)
                claims.append(
                    TypedClaimV31(
                        claim_id=next_id(),
                        source_id=case_id,
                        source_span=verb,
                        normalized_field="CommandLine",
                        authorized_evidence_id=hits[0][0],
                        logsource_category=logcat,
                        requirement_type="OBSERVABLE_ACTION",
                        boolean_modality="GLOBAL_REQUIRED",
                        evidence_support_status="OBSERVED_ENTAILED",
                    )
                )

    return BehavioralRepresentationV31(
        logsource_category=logcat,
        claims=claims,
        alternative_groups=alt_groups,
        reused_v2_requirements=reused_v2,
    )


def admit_evidence_grounded_candidates_v31(
    *,
    ticket: Dict[str, Any],
    rep: BehavioralRepresentationV31,
    observed_facts: List[Dict[str, Any]],
    reference_records: List[Dict[str, Any]],
) -> List[CandidateV31]:
    """Admit JOINTLY_SUPPORTED and OBSERVED_SUPPORTED candidates with explicit claim bindings."""
    logcat = rep.logsource_category
    allowed_fields = ALLOWED_LOGSOURCE_FIELDS.get(logcat, set())
    gsel_v2 = build_gsel_v2_behavioral_bundle(
        logsource_category=logcat,
        detection_objective=f"{ticket.get('title', '')}. {ticket.get('description', '')}".strip(),
        observed_records=observed_facts,
        reference_records=reference_records,
    )

    admitted: List[CandidateV31] = []
    by_pid: Dict[str, CandidateV31] = {}

    for h in gsel_v2.behavioral_hypotheses:
        pid = f"{h.logsource_category}:{h.field}:{h.operator}:{h.value}"
        if pid not in by_pid:
            c = CandidateV31(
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
            )
            by_pid[pid] = c
            admitted.append(c)

    for cl in rep.claims:
        if cl.requirement_type in ("UNOBSERVABLE_INTENT", "UNSUPPORTED_CLAIM"):
            continue
        if cl.evidence_support_status != "OBSERVED_ENTAILED" or not cl.authorized_evidence_id or not cl.normalized_field:
            continue
        fld = cl.normalized_field
        if fld not in allowed_fields:
            continue

        op: Literal["equals", "contains", "startswith", "endswith"] = "endswith" if fld == "Image" else "contains"
        val = f"\\{cl.source_span}" if (fld == "Image" and not cl.source_span.startswith("\\")) else cl.source_span
        pid = f"{logcat}:{fld}:{op}:{val}"
        obs_obj = next((o for o in observed_facts if o.get("evidence_id") == cl.authorized_evidence_id), None)
        obs_val = str(((obs_obj or {}).get("normalized_fields") or {}).get(fld) or "")
        if not evaluate_operator_semantics_p60(observed_value=obs_val, operator=op, expected_value=val):
            continue

        if pid in by_pid:
            if cl.claim_id not in by_pid[pid].claim_ids:
                by_pid[pid].claim_ids.append(cl.claim_id)
        else:
            cid = "obs_" + hashlib.sha256(f"{pid.lower()}|{cl.authorized_evidence_id}".encode("utf-8")).hexdigest()[:10]
            c = CandidateV31(
                candidate_id=cid,
                canonical_predicate_id=pid,
                logsource_category=logcat,
                field=fld,
                operator=op,
                value=val,
                observed_source_ref=cl.authorized_evidence_id,
                reference_knowledge_id=None,
                provenance_class="OBSERVED_SUPPORTED",
                claim_ids=[cl.claim_id],
                admitted=True,
            )
            by_pid[pid] = c
            admitted.append(c)

    # Bind existing jointly-supported candidates to matching claims on strict role+field+token
    for cl in rep.claims:
        allowed_for_role = ROLE_ALLOWED_FIELDS.get(cl.requirement_type, allowed_fields)
        for c in admitted:
            if not c.admitted or c.field not in allowed_for_role:
                continue
            if cl.authorized_evidence_id and c.observed_source_ref and cl.authorized_evidence_id != c.observed_source_ref:
                continue
            if cl.source_span.lower() in c.value.lower() and cl.claim_id not in c.claim_ids:
                c.claim_ids.append(cl.claim_id)

    # Reject reference-only guidance as observed facts
    for ref in reference_records:
        rid = str(ref.get("evidence_id") or "")
        rtxt = str(ref.get("canonical_text") or ref.get("description") or "")
        for m in _EXE_RE.finditer(rtxt):
            tok = m.group(1)
            if not _find_obs_matches(observed_facts, tok, allowed_fields):
                pid = f"{logcat}:Image:endswith:\\{tok}"
                if pid not in by_pid:
                    c = CandidateV31(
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
                    )
                    by_pid[pid] = c
                    admitted.append(c)

    return admitted


def map_claims_to_predicates_v31(
    *,
    rep: BehavioralRepresentationV31,
    candidates: List[CandidateV31],
) -> List[TypedClaimMappingV31]:
    """P64: Strict typed mapping requiring role->field, logsource, observation, and operator compatibility."""
    admitted = [c for c in candidates if c.admitted]
    mappings: List[TypedClaimMappingV31] = []

    for cl in rep.claims:
        if cl.requirement_type in ("UNOBSERVABLE_INTENT", "UNSUPPORTED_CLAIM"):
            mappings.append(
                TypedClaimMappingV31(
                    claim_id=cl.claim_id,
                    requirement_type=cl.requirement_type,
                    required_boolean_relationship=cl.boolean_modality,
                    support_classification="UNSUPPORTED" if cl.requirement_type == "UNSUPPORTED_CLAIM" else "UNRESOLVED",
                )
            )
            continue

        allowed_for_role = ROLE_ALLOWED_FIELDS.get(cl.requirement_type, set())
        matched: List[CandidateV31] = []
        for c in admitted:
            if c.logsource_category != cl.logsource_category:
                continue
            if c.field not in allowed_for_role:
                continue
            if cl.normalized_field and c.field != cl.normalized_field:
                continue
            if cl.authorized_evidence_id and c.observed_source_ref != cl.authorized_evidence_id:
                continue
            if cl.source_span.lower() not in c.value.lower():
                continue
            matched.append(c)

        if not matched:
            mappings.append(
                TypedClaimMappingV31(
                    claim_id=cl.claim_id,
                    requirement_type=cl.requirement_type,
                    evidence_id=cl.authorized_evidence_id,
                    required_boolean_relationship=cl.boolean_modality,
                    support_classification="UNSUPPORTED" if cl.evidence_support_status == "UNOBSERVED_OR_UNSUPPORTED" else "UNRESOLVED",
                )
            )
            continue

        exact = any(cl.source_span.lower() == c.value.lstrip("\\").lower() for c in matched)
        mappings.append(
            TypedClaimMappingV31(
                claim_id=cl.claim_id,
                requirement_type=cl.requirement_type,
                evidence_id=cl.authorized_evidence_id,
                candidate_ids=[c.candidate_id for c in matched],
                canonical_predicate_ids=[c.canonical_predicate_id for c in matched],
                required_boolean_relationship=cl.boolean_modality,
                support_classification="EXACT_SUPPORT" if exact else "JUSTIFIED_GENERALIZED_SUPPORT",
            )
        )
    return mappings


def verify_branch_satisfiability_p66(
    *,
    branch_candidates: List[CandidateV31],
    declared_logsource: str,
) -> Tuple[bool, List[str]]:
    """P66: Verify single-valued field consistency, operator compatibility, and logsource scope."""
    errors: List[str] = []
    if not branch_candidates:
        return False, ["EMPTY_BRANCH"]

    allowed_fields = ALLOWED_LOGSOURCE_FIELDS.get(declared_logsource, set())
    by_field: Dict[str, List[CandidateV31]] = {}
    for c in branch_candidates:
        if c.logsource_category != declared_logsource:
            errors.append(f"CROSS_LOGSOURCE_CONJUNCTION:{c.candidate_id}:{c.logsource_category}!={declared_logsource}")
        if c.field not in allowed_fields:
            errors.append(f"DISALLOWED_FIELD:{c.candidate_id}:{c.field}")
        by_field.setdefault(c.field, []).append(c)

    for fld, preds in by_field.items():
        if fld not in SINGLE_VALUED_FIELDS or len(preds) < 2:
            continue
        eq_vals = {p.value.lower() for p in preds if p.operator == "equals"}
        if len(eq_vals) > 1:
            errors.append(f"CONTRADICTORY_EQUALS_ON_{fld}:{sorted(eq_vals)}")
        for eqv in eq_vals:
            for p in preds:
                if p.operator != "equals" and not evaluate_operator_semantics_p60(
                    observed_value=eqv, operator=p.operator, expected_value=p.value
                ):
                    errors.append(f"EQUALS_INCOMPATIBLE_WITH_{p.operator.upper()}_ON_{fld}")
        end_vals = [p.value.lower() for p in preds if p.operator == "endswith"]
        if len(end_vals) > 1:
            for i in range(len(end_vals)):
                for j in range(i + 1, len(end_vals)):
                    if not (end_vals[i].endswith(end_vals[j]) or end_vals[j].endswith(end_vals[i])):
                        errors.append(f"INCOMPATIBLE_ENDSWITH_ON_{fld}:{end_vals[i]}_vs_{end_vals[j]}")
        start_vals = [p.value.lower() for p in preds if p.operator == "startswith"]
        if len(start_vals) > 1:
            for i in range(len(start_vals)):
                for j in range(i + 1, len(start_vals)):
                    if not (start_vals[i].startswith(start_vals[j]) or start_vals[j].startswith(start_vals[i])):
                        errors.append(f"INCOMPATIBLE_STARTSWITH_ON_{fld}:{start_vals[i]}_vs_{start_vals[j]}")

    return len(errors) == 0, errors


def assess_task05a1_feasibility(
    *,
    rep: BehavioralRepresentationV31,
    candidates: List[CandidateV31],
    mappings: List[TypedClaimMappingV31],
    max_search_branches: int = 16,
) -> Dict[str, Any]:
    """P63, P65, P66: Branch-aware feasibility with explicit alternative member & satisfiability checks."""
    if not ALLOWED_LOGSOURCE_FIELDS.get(rep.logsource_category):
        return {"feasibility_status": "UNSUPPORTED_TELEMETRY", "witnesses": []}

    essential = [c for c in rep.claims if c.requirement_type != "UNOBSERVABLE_INTENT"]
    admitted = [c for c in candidates if c.admitted]
    if not essential or not admitted:
        return {"feasibility_status": "INSUFFICIENT_EVIDENCE", "witnesses": []}

    cand_by_id = {c.candidate_id: c for c in admitted}
    map_by_cid = {m.claim_id: m for m in mappings}

    global_claims = [c for c in essential if c.boolean_modality == "GLOBAL_REQUIRED"]
    branch_local_claims = [c for c in essential if c.boolean_modality == "BRANCH_LOCAL_REQUIRED"]
    unresolved_claims = [c for c in essential if c.boolean_modality == "UNRESOLVED"]

    # Check global claims
    global_cids: List[str] = []
    missing_global: List[str] = []
    for gc in global_claims:
        m = map_by_cid.get(gc.claim_id)
        if m and m.candidate_ids:
            if m.candidate_ids[0] not in global_cids:
                global_cids.append(m.candidate_ids[0])
        else:
            missing_global.append(gc.claim_id)

    # Check branch-local claims per observation
    missing_branch_local: List[str] = []
    bl_by_obs: Dict[str, List[Tuple[str, str]]] = {}
    for bl in branch_local_claims:
        m = map_by_cid.get(bl.claim_id)
        if not m or not m.candidate_ids:
            missing_branch_local.append(bl.claim_id)
        else:
            ev = bl.authorized_evidence_id or "OBS"
            bl_by_obs.setdefault(ev, []).append((bl.claim_id, m.candidate_ids[0]))

    # Check alternative groups (P63: verify BOTH group coverage AND individual member coverage!)
    alt_choices: List[List[Tuple[str, str]]] = []
    missing_alt_members: List[str] = []
    unresolved_alt_groups: List[str] = []
    for gid, grp in rep.alternative_groups.items():
        if grp.coverage_policy == "UNRESOLVED":
            unresolved_alt_groups.append(gid)
            continue
        member_opts: List[Tuple[str, str]] = []
        for mid in grp.member_claim_ids:
            m = map_by_cid.get(mid)
            if m and m.candidate_ids:
                member_opts.append((mid, m.candidate_ids[0]))
            elif grp.coverage_policy == "ALL_MEMBERS_REQUIRED":
                missing_alt_members.append(mid)
        if not member_opts:
            missing_alt_members.extend(grp.member_claim_ids)
        else:
            alt_choices.append(member_opts)

    if not global_cids and not alt_choices and not bl_by_obs:
        return {"feasibility_status": "INSUFFICIENT_EVIDENCE", "witnesses": []}

    # Bounded combination check (P66)
    total_combos = 1
    for opts in alt_choices:
        total_combos *= len(opts)
    if total_combos > max_search_branches:
        return {
            "feasibility_status": "SEARCH_LIMIT_REACHED",
            "witnesses": [],
            "total_combinations": total_combos,
            "max_search_branches": max_search_branches,
        }

    # Build branches WITHOUT unsupported cross-observation branch-local products (P65)
    raw_branches: List[Tuple[List[str], List[str], List[str]]] = []
    for combo in (itertools.product(*alt_choices) if alt_choices else [()]):
        cids = list(global_cids)
        alt_mids: List[str] = []
        for mid, cid in combo:
            alt_mids.append(mid)
            if cid not in cids:
                cids.append(cid)
        if bl_by_obs:
            # Bind branch-local claims matching this branch's observation(s) if any, else one branch per obs
            obs_keys = sorted(bl_by_obs.keys())
            for ok in obs_keys:
                bcids = list(cids)
                bl_mids: List[str] = []
                for bl_mid, bl_cid in bl_by_obs[ok]:
                    bl_mids.append(bl_mid)
                    if bl_cid not in bcids:
                        bcids.append(bl_cid)
                raw_branches.append((bcids, bl_mids, alt_mids))
        else:
            raw_branches.append((cids, [], alt_mids))

    witnesses: List[BranchWitnessV31] = []
    infeasible_errors: List[str] = []
    for i, (bcids, bl_mids, alt_mids) in enumerate(raw_branches, start=1):
        bcands = [cand_by_id[cid] for cid in bcids if cid in cand_by_id]
        sat, errs = verify_branch_satisfiability_p66(
            branch_candidates=bcands, declared_logsource=rep.logsource_category
        )
        if not sat:
            infeasible_errors.extend(errs)
        witnesses.append(
            BranchWitnessV31(
                branch_id=f"BR_{i:02d}",
                evidence_ids=sorted({c.observed_source_ref for c in bcands if c.observed_source_ref}),
                candidate_ids=bcids,
                global_claim_ids=[c.claim_id for c in global_claims if c.claim_id not in missing_global],
                branch_local_claim_ids=bl_mids,
                alt_member_claim_ids=alt_mids,
                satisfiable=sat,
                satisfiability_errors=errs,
            )
        )

    sat_witnesses = [w for w in witnesses if w.satisfiable]
    if not sat_witnesses:
        return {
            "feasibility_status": "LOGICALLY_INFEASIBLE",
            "witnesses": [w.model_dump() for w in witnesses],
            "satisfiability_errors": sorted(set(infeasible_errors)),
        }

    if missing_global or missing_branch_local or missing_alt_members or unresolved_claims or unresolved_alt_groups:
        return {
            "feasibility_status": "PARTIAL_BEHAVIORAL_REPRESENTATION_FEASIBLE",
            "witnesses": [w.model_dump() for w in sat_witnesses],
            "missing_global_claims": missing_global,
            "missing_branch_local_claims": missing_branch_local,
            "missing_alt_members": missing_alt_members,
            "unresolved_claims": [c.claim_id for c in unresolved_claims],
            "unresolved_alt_groups": unresolved_alt_groups,
        }

    return {
        "feasibility_status": "FULL_BEHAVIORAL_REPRESENTATION_FEASIBLE",
        "witnesses": [w.model_dump() for w in sat_witnesses],
        "missing_global_claims": [],
        "missing_branch_local_claims": [],
        "missing_alt_members": [],
        "unresolved_claims": [],
        "unresolved_alt_groups": [],
    }


def verify_task05_c0_v4(
    *,
    ticket: Dict[str, Any],
    spec_dict: Dict[str, Any],
    rep: BehavioralRepresentationV31,
    candidates: List[CandidateV31],
    observed_facts: List[Dict[str, Any]],
    reference_records: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """P67: Isolated provenance-aware C0 verifier preserving all legacy safety invariants."""
    ls_cat = str((spec_dict.get("log_source") or {}).get("category") or "").strip()
    allowed_fields = ALLOWED_LOGSOURCE_FIELDS.get(ls_cat, set())
    obs_by_id = {str(o.get("evidence_id") or ""): o for o in observed_facts}
    ref_ids = {str(r.get("evidence_id") or "") for r in reference_records if r.get("evidence_id")}
    cand_by_id = {c.candidate_id: c for c in candidates}
    claim_by_id = {c.claim_id: c for c in rep.claims}

    violations: List[str] = []
    sel_by_id = {str(s["selection_id"]): s for s in (spec_dict.get("selection_conditions") or [])}

    for sid, sel in sel_by_id.items():
        cand = cand_by_id.get(sid)
        if cand is None:
            violations.append(f"UNKNOWN_CANDIDATE:{sid}")
            continue
        if not cand.admitted or cand.provenance_class in ("REFERENCE_GUIDANCE_SUPPORTED", "UNRESOLVED_OR_UNSUPPORTED"):
            violations.append(f"UNSUPPORTED_PROVENANCE_ADMISSION:{sid}:{cand.provenance_class}")
            continue
        if cand.logsource_category != ls_cat or cand.field not in allowed_fields:
            violations.append(f"LOGSOURCE_OR_FIELD_INCOMPATIBLE:{sid}:{cand.field}")
            continue

        obs_id = cand.observed_source_ref
        if not obs_id or obs_id not in obs_by_id:
            violations.append(f"MISSING_OR_INVALID_OBSERVED_REF:{sid}:{obs_id}")
            continue

        obs_nf = obs_by_id[obs_id].get("normalized_fields") or {}
        if cand.field not in obs_nf:
            violations.append(f"OBSERVED_FIELD_ABSENT:{sid}:{cand.field}")
            continue

        obs_val = str(obs_nf[cand.field])
        if not evaluate_operator_semantics_p60(observed_value=obs_val, operator=cand.operator, expected_value=cand.value):
            violations.append(f"OPERATOR_SEMANTICS_FAILED:{sid}:{cand.operator}:{cand.value}")
            continue

        # Must bind to a relevant non-unobservable behavioral claim
        valid_claims = [
            cid for cid in cand.claim_ids
            if cid in claim_by_id and claim_by_id[cid].requirement_type not in ("UNOBSERVABLE_INTENT", "UNSUPPORTED_CLAIM")
        ]
        if not valid_claims:
            violations.append(f"NO_VALID_BEHAVIORAL_CLAIM_BINDING:{sid}")
            continue

        if cand.provenance_class == "JOINTLY_SUPPORTED":
            if not cand.reference_knowledge_id or cand.reference_knowledge_id not in ref_ids:
                violations.append(f"INVALID_REFERENCE_REF:{sid}:{cand.reference_knowledge_id}")

    # Verify DNF branch satisfiability (P66) & telemetry pairing invariant
    cond_str = str(spec_dict.get("condition") or "")
    try:
        dnf = _ast_to_dnf(parse_condition(cond_str))
    except Exception:
        dnf = []
        violations.append("INVALID_CONDITION_SYNTAX")

    for br in dnf:
        bcands = [cand_by_id[s] for s in br if s in cand_by_id]
        sat, berrs = verify_branch_satisfiability_p66(branch_candidates=bcands, declared_logsource=ls_cat)
        if not sat:
            violations.extend(berrs)
        if ls_cat in ("process_creation", "registry_event", "file_event"):
            flds = {c.field for c in bcands}
            if flds <= {"Image", "ParentImage"}:
                violations.append("EXECUTABLE_VERIFICATION_REQUIREMENT_UNSATISFIED:IMAGE_ONLY_BRANCH")

    return {
        "verifier_version": f"{TASK05A1_VERSION}_c0_v4",
        "c0_v4_accepted": len(violations) == 0 and len(dnf) > 0,
        "violations": sorted(set(violations)),
        "dnf_branch_count": len(dnf),
    }


def _build_val_ctx_v31(ticket: Dict[str, Any], observed_facts: List[Dict[str, Any]], reference_records: List[Dict[str, Any]]) -> DetectionGenerationContext:
    ls_cat = str(ticket.get("logsource_category") or "")
    allowed = sorted(ALLOWED_LOGSOURCE_FIELDS.get(ls_cat, set()))
    ev_items: List[ContextEvidenceItem] = []
    for obs in observed_facts:
        nf = obs.get("normalized_fields") or {}
        ev_items.append(
            ContextEvidenceItem(
                evidence_id=obs["evidence_id"],
                evidence_role="observation",
                evidence_type="observation",
                source="structured_telemetry",
                normalized_value=str(nf.get("CommandLine") or nf.get("TargetFilename") or nf.get("TargetObject") or nf.get("QueryName") or nf.get("Image") or ""),
                raw_value=json.dumps(nf, ensure_ascii=False)[:480],
                context=f"logsource={ls_cat}",
            )
        )
    for r in reference_records:
        ev_items.append(
            ContextEvidenceItem(
                evidence_id=r["evidence_id"],
                evidence_role="reference_knowledge",
                evidence_type=str(r.get("record_kind") or "procedure"),
                source=str(r.get("source") or "shared_catalog_v2"),
                normalized_value=str(r.get("canonical_text") or "")[:480],
                raw_value=str(r.get("canonical_text") or "")[:480],
                context=f"origin={r.get('retrieval_origin') or 'FLAT'}",
            )
        )
    return DetectionGenerationContext(
        ticket=ContextTicketSummary(
            ticket_id=str(ticket.get("case_id") or "neutral"),
            title=str(ticket.get("title") or ""),
            description=str(ticket.get("description") or ""),
            source="alert_replay",
        ),
        allowed_fields=allowed,
        evidence_items=ev_items,
    )


def run_task05a1_verified_generation(
    *,
    ticket: Dict[str, Any],
    observed_facts: List[Dict[str, Any]],
    reference_records: List[Dict[str, Any]],
    branch_local_specs: Optional[List[Dict[str, Any]]] = None,
    max_search_branches: int = 16,
) -> Dict[str, Any]:
    """P69: Complete offline verified generation path (0 LLM calls)."""
    rep = extract_typed_behavioral_claims_v31(
        ticket=ticket, observed_facts=observed_facts, branch_local_specs=branch_local_specs
    )
    cands = admit_evidence_grounded_candidates_v31(
        ticket=ticket, rep=rep, observed_facts=observed_facts, reference_records=reference_records
    )
    maps = map_claims_to_predicates_v31(rep=rep, candidates=cands)
    feas = assess_task05a1_feasibility(
        rep=rep, candidates=cands, mappings=maps, max_search_branches=max_search_branches
    )

    out: Dict[str, Any] = {
        "version": TASK05A1_VERSION,
        "case_id": ticket.get("case_id"),
        "representation": rep.model_dump(),
        "candidates": [c.model_dump() for c in cands],
        "mappings": [m.model_dump() for m in maps],
        "feasibility": feas,
        "legacy_c0_compatible": False,
        "c0_v4_accepted": False,
        "overall_status": "ABSTAINED",
        "sigma_yaml": None,
        "final_spec_dict": None,
        "normalized_dnf": None,
    }

    fst = feas["feasibility_status"]
    witnesses = feas.get("witnesses") or []
    if fst not in ("FULL_BEHAVIORAL_REPRESENTATION_FEASIBLE", "PARTIAL_BEHAVIORAL_REPRESENTATION_FEASIBLE") or not witnesses:
        out["overall_status"] = "ABSTAINED"
        return out

    # Deterministic selection directly from verified satisfiable witnesses
    cand_by_id = {c.candidate_id: c for c in cands if c.admitted}
    sel_ids: List[str] = []
    branch_exprs: List[str] = []
    for w in witnesses:
        cids = list(w["candidate_ids"])
        for cid in cids:
            if cid not in sel_ids:
                sel_ids.append(cid)
        branch_exprs.append("(" + " and ".join(cids) + ")" if len(witnesses) > 1 and len(cids) > 1 else " and ".join(cids))
    cond_str = " or ".join(branch_exprs)

    ls_cat = str(ticket.get("logsource_category") or "")
    sel_conds = [
        {
            "selection_id": cid,
            "field": cand_by_id[cid].field,
            "operator": cand_by_id[cid].operator,
            "value": cand_by_id[cid].value,
            "evidence_ids": [
                e for e in (cand_by_id[cid].observed_source_ref, cand_by_id[cid].reference_knowledge_id) if e
            ],
        }
        for cid in sel_ids
        if cid in cand_by_id
    ]
    spec_dict: Dict[str, Any] = {
        "ticket_id": str(ticket.get("case_id") or "neutral"),
        "evidence_bundle_id": f"task05a1_{ticket.get('case_id') or 'neutral'}",
        "title": str(ticket.get("title") or "Task 05A.1 Rule"),
        "detection_objective": f"Detect {ls_cat} behavior matching {len(sel_conds)} verified predicates across {len(witnesses)} branch(es).",
        "rationale": f"Verified witness branches ({len(witnesses)}) from authorized observations.",
        "log_source": {"category": ls_cat, "product": str(ticket.get("platform") or "windows")},
        "selection_conditions": sel_conds,
        "condition": cond_str,
        "validation_status": "VERIFIED",
    }

    # Check legacy C0 compatibility honestly without bypass
    gsel_hyps = [
        {
            "candidate_id": c.candidate_id,
            "logsource_category": c.logsource_category,
            "field": c.field,
            "operator": c.operator,
            "value": c.value,
            "observed_source_ref": c.observed_source_ref or "",
            "observed_source_span": c.value,
            "reference_knowledge_id": c.reference_knowledge_id or "",
            "support_strength": "LITERAL_REFERENCE_SUPPORT" if c.provenance_class == "JOINTLY_SUPPORTED" else "LEXICAL_REFERENCE_MENTION_ONLY",
            "verification_status": "ELIGIBLE",
            "semantic_justification": "Task 05A.1 deterministic witness",
            "verification_requirements": ["MUST_PAIR_WITH_COMMAND_OR_TARGET_PREDICATE"] if c.field == "Image" else [],
            "scope_and_limitations": "Task 05A.1",
        }
        for c in cand_by_id.values()
        if c.candidate_id in sel_ids
    ]
    v2_bundle = GselV2GroundingBundle(
        logsource_category=ls_cat,
        observed_facts=observed_facts,
        reference_guidance=reference_records,
        behavioral_hypotheses=gsel_hyps,
    )
    leg_c0 = verify_task03g_c0(ticket=ticket, spec_dict=spec_dict, gsel_bundle=v2_bundle)
    out["legacy_c0_compatible"] = bool(leg_c0.get("c0_accepted"))

    # New provenance-aware C0 v4 verification
    c0_v4 = verify_task05_c0_v4(
        ticket=ticket,
        spec_dict=spec_dict,
        rep=rep,
        candidates=cands,
        observed_facts=observed_facts,
        reference_records=reference_records,
    )
    out["c0_v4"] = c0_v4
    out["c0_v4_accepted"] = bool(c0_v4["c0_v4_accepted"])
    if not c0_v4["c0_v4_accepted"]:
        out["overall_status"] = "C0_V4_REJECTED"
        return out

    # Boolean canonicalization (preserving DNF semantics)
    dnf = _ast_to_dnf(parse_condition(cond_str))
    norm_branches: List[str] = []
    for br in dnf:
        preds: List[str] = []
        for sid in br:
            s = next((x for x in sel_conds if x["selection_id"] == sid), None)
            if s:
                ck = _canonical_predicate_key(s, platform="windows", logsource_category=ls_cat)
                preds.append("|".join(ck) if ck is not None else f"{s['field']}|{s['operator']}|{s['value']}".lower())
        norm_branches.append(" & ".join(sorted(set(preds))))
    out["normalized_dnf"] = " OR ".join(sorted(set(norm_branches)))
    out["final_spec_dict"] = spec_dict

    # Sigma compilation & pySigma validation (unmocked!)
    val_ctx = _build_val_ctx(ticket, {"observed_facts": observed_facts, "reference_guidance": reference_records}, "task05a1")
    spec_model = DetectionSpecification.model_validate(spec_dict)
    comp = DeterministicSigmaCompiler().compile(spec_model, val_ctx)
    if comp.status != SigmaCompilationStatus.COMPILED or not comp.yaml_rule:
        out["overall_status"] = "SIGMA_COMPILATION_FAILED"
        out["compilation_errors"] = [getattr(e, "message", str(e)) for e in getattr(comp, "diagnostics", [])]
        return out

    pys = PySigmaAdapter().analyze_yaml(comp.yaml_rule)
    if len(pys.errors) > 0:
        out["overall_status"] = "PYSIGMA_VALIDATION_FAILED"
        out["pysigma_errors"] = list(pys.errors)
        return out

    out["sigma_yaml"] = comp.yaml_rule
    out["overall_status"] = "SUCCEEDED_PARTIAL" if fst == "PARTIAL_BEHAVIORAL_REPRESENTATION_FEASIBLE" else "SUCCEEDED_FULL"
    return out
