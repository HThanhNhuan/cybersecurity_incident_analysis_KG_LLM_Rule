"""Separately versioned GSEL V2 Behavioral Grounding Contract (Offline Development Candidate).

Preserves GroundedPredicateSelectionV1 (grounded_predicate_selection.py) untouched.
Uses identical abstraction, materialization, and verification policies across M2 and M3;
only knowledge acquisition and resulting reference evidence availability differ between arms.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Dict, List, Optional, Tuple

from pydantic import BaseModel, ConfigDict, Field

GSEL_V2_VERSION = "gsel_v2"

GENERIC_FORBIDDEN_TOKENS = {
    "exe", "dll", "bat", "vbs", "ps1", "windows", "system32", "syswow64",
    "c:", "c:\\", "users", "public", "temp", "appdata", "local", "roaming",
    "http", "https", "microsoft", "program", "files", "programdata",
}

ALLOWED_LOGSOURCE_FIELDS: Dict[str, set] = {
    "process_creation": {"Image", "CommandLine", "ParentImage"},
    "registry_event": {"Image", "TargetObject"},
    "file_event": {"Image", "TargetFilename"},
    "dns_query": {"Image", "QueryName"},
    "network_connection": {"Image", "DestinationIp", "DestinationPort"},
}


def _stable_id(prefix: str, payload: Dict[str, Any]) -> str:
    d = hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")).hexdigest()
    return f"{prefix}_{d[:12]}"


class BehavioralHypothesisCandidate(BaseModel):
    """Source-backed behavioral predicate candidate requiring both observed entailment and reference support."""
    model_config = ConfigDict(extra="forbid")

    candidate_id: str
    epistemic_tier: str = Field(default="SOURCE_BACKED_BEHAVIORAL_HYPOTHESIS")
    logsource_category: str
    field: str
    operator: str
    value: str
    observed_source_ref: str
    observed_source_span: str
    reference_knowledge_id: str
    support_strength: str = Field(default="LEXICAL_REFERENCE_MENTION_ONLY")  # LITERAL_REFERENCE_SUPPORT | SEMANTIC_REFERENCE_SUPPORT | LEXICAL_REFERENCE_MENTION_ONLY | UNVERIFIED_BEHAVIORAL_HYPOTHESIS
    verification_status: str = Field(default="ELIGIBLE")  # ELIGIBLE | PENDING_REVIEW
    semantic_justification: str
    verification_requirements: List[str]
    scope_and_limitations: str


class GselV2GroundingBundle(BaseModel):
    """Four-tier epistemic grounding bundle for GSEL V2."""
    model_config = ConfigDict(extra="forbid")

    gsel_version: str = Field(default=GSEL_V2_VERSION)
    logsource_category: str
    observed_facts: List[Dict[str, Any]] = Field(default_factory=list)
    schema_constraints: Dict[str, Any] = Field(default_factory=dict)
    reference_guidance: List[Dict[str, Any]] = Field(default_factory=list)
    behavioral_hypotheses: List[BehavioralHypothesisCandidate] = Field(default_factory=list)
    unverified_semantic_hypotheses: List[BehavioralHypothesisCandidate] = Field(default_factory=list)
    rejected_candidates: List[Dict[str, Any]] = Field(default_factory=list)


def _sanitize_reference_text_for_tokens(ref_text: str) -> str:
    """Exclude STIX metadata, UUID fragments, and URL components before behavioral token extraction."""
    txt = str(ref_text or "")
    # Replace markdown links [label](url) with just label
    txt = re.sub(r"\[([^\]]+)\]\(https?://[^)]+\)", r"\1", txt)
    # Strip bare URLs
    txt = re.sub(r"https?://[^\s\)\]\>\"']+", " ", txt)
    # Strip STIX IDs (e.g. x-mitre-data-component--uuid) and standalone UUIDs
    txt = re.sub(r"[a-z0-9-]+--[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", " ", txt, flags=re.IGNORECASE)
    txt = re.sub(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", " ", txt, flags=re.IGNORECASE)
    # Strip JSON STIX metadata keys
    txt = re.sub(r'"x_mitre_[a-z0-9_]+"\s*:\s*"[^"]*"', " ", txt, flags=re.IGNORECASE)
    return txt


def _has_substantive_behavioral_context(clean_text: str) -> bool:
    """Require substantive behavioral/detection prose rather than bare taxonomy names."""
    words = re.findall(r"[a-zA-Z0-9_]+", clean_text or "")
    return len(words) >= 8


def _extract_reference_tokens(ref_text: str) -> List[str]:
    """Extract candidate CLI flags, DLL/script suffixes, or registry/path markers from sanitized reference text."""
    clean = _sanitize_reference_text_for_tokens(ref_text)
    tokens: List[str] = []
    # Match CLI flags (/Create, -decode, -enc), file/DLL names (scrobj.dll, .hta), or registry/path fragments
    for m in re.findall(r"(?:--?[A-Za-z0-9_]{2,}|/[A-Za-z0-9_]{2,}|[A-Za-z0-9_.-]+\.(?:dll|exe|hta|sct|vbs|ps1)|\\CurrentVersion\\Run|\\Start Menu\\Programs\\Startup\\|shadowcopy\s+delete)", clean, flags=re.IGNORECASE):
        tok = m.strip()
        if tok.lower() not in GENERIC_FORBIDDEN_TOKENS and len(tok) >= 3:
            tokens.append(tok)
    return list(dict.fromkeys(tokens))


def build_gsel_v2_behavioral_bundle(
    *,
    logsource_category: str,
    detection_objective: str,
    observed_records: List[Dict[str, Any]],
    reference_records: List[Dict[str, Any]],
) -> GselV2GroundingBundle:
    """Build 4-tier GSEL V2 bundle using identical policy regardless of whether reference came from M2 or M3."""
    allowed_fields = ALLOWED_LOGSOURCE_FIELDS.get(logsource_category, set())
    schema_constraints = {
        "logsource_category": logsource_category,
        "allowed_fields": sorted(allowed_fields),
        "allowed_behavioral_operators": ["endswith", "contains"],
        "requires_observed_entailment": True,
        "requires_reference_support": True,
    }

    hypotheses: List[BehavioralHypothesisCandidate] = []
    unverified_hypotheses: List[BehavioralHypothesisCandidate] = []
    rejected: List[Dict[str, Any]] = []
    seen_keys: set = set()

    if not str(detection_objective or "").strip():
        return GselV2GroundingBundle(
            logsource_category=logsource_category,
            observed_facts=observed_records,
            schema_constraints=schema_constraints,
            reference_guidance=reference_records,
            rejected_candidates=[{"reason": "MISSING_DETECTION_OBJECTIVE"}],
        )

    # Collect reference-supported tokens per sanitized reference record
    ref_token_map: List[Tuple[str, str, str, bool, List[str]]] = []
    for ref in reference_records:
        rid = str(ref.get("evidence_id") or ref.get("node_id") or "")
        rkind = str(ref.get("record_kind") or "cti_reference")
        raw_rtxt = str(ref.get("canonical_text") or ref.get("description") or "")
        clean_rtxt = _sanitize_reference_text_for_tokens(raw_rtxt)
        is_substantive = _has_substantive_behavioral_context(clean_rtxt)
        toks = _extract_reference_tokens(raw_rtxt)
        if rid and toks:
            ref_token_map.append((rid, rkind, clean_rtxt, is_substantive, toks))

    for obs in observed_records:
        ev_id = str(obs.get("evidence_id") or "")
        fields = obs.get("normalized_fields") or {}
        if not ev_id or not isinstance(fields, dict):
            continue

        for fld, raw_val in fields.items():
            if fld not in allowed_fields or raw_val is None:
                continue
            val_str = str(raw_val)
            val_low = val_str.lower()

            # 1. Image basename endswith hypothesis (requires reference mention of the executable basename)
            if fld == "Image":
                exe_name = val_str.replace("/", "\\").split("\\")[-1]
                exe_suffix = f"\\{exe_name}"
                supporting_refs = [
                    (
                        str(ref.get("evidence_id") or ref.get("node_id") or ""),
                        _has_substantive_behavioral_context(_sanitize_reference_text_for_tokens(str(ref.get("canonical_text") or ref.get("description") or ""))),
                    )
                    for ref in reference_records
                    if str(ref.get("evidence_id") or ref.get("node_id") or "")
                    and exe_name.lower() in _sanitize_reference_text_for_tokens(str(ref.get("canonical_text") or ref.get("description") or "")).lower()
                ]
                if not supporting_refs:
                    rejected.append({"field": fld, "value": exe_suffix, "observed_source_ref": ev_id, "reason": "NO_REFERENCE_SUPPORT_FOR_IMAGE_SUFFIX"})
                    continue
                # Prefer substantive behavioral reference over bare lexical mention
                supporting_refs.sort(key=lambda x: (0 if x[1] else 1))
                ref_id, is_substantive = supporting_refs[0]
                key = (fld, "endswith", exe_suffix.lower(), ev_id, ref_id)
                if key not in seen_keys:
                    seen_keys.add(key)
                    supp_strength = "LITERAL_REFERENCE_SUPPORT" if is_substantive else "LEXICAL_REFERENCE_MENTION_ONLY"
                    hypotheses.append(
                        BehavioralHypothesisCandidate(
                            candidate_id=_stable_id("beh", {"f": fld, "o": "endswith", "v": exe_suffix, "e": ev_id, "r": ref_id}),
                            logsource_category=logsource_category,
                            field=fld,
                            operator="endswith",
                            value=exe_suffix,
                            observed_source_ref=ev_id,
                            observed_source_span=f'{fld} = "{val_str}"',
                            reference_knowledge_id=ref_id,
                            support_strength=supp_strength,
                            verification_status="ELIGIBLE",
                            semantic_justification=f"Executable suffix '{exe_suffix}' is entailed by observed '{ev_id}' and corroborated by reference '{ref_id}' ({supp_strength}).",
                            verification_requirements=["MUST_PAIR_WITH_COMMAND_OR_TARGET_PREDICATE"],
                            scope_and_limitations="Matches executable basename regardless of directory path; insufficient alone without behavioral/target predicate.",
                        )
                    )
                continue

            # 2. Behavioral token contains hypothesis (must be entailed by observed value AND supported by reference)
            obs_exe = str(fields.get("Image") or "").replace("/", "\\").split("\\")[-1].lower()
            for rid, _, _, is_substantive, ref_toks in ref_token_map:
                for tok in ref_toks:
                    if fld == "CommandLine" and obs_exe and tok.lower() == obs_exe:
                        continue
                    if tok.lower() in GENERIC_FORBIDDEN_TOKENS or len(tok) < 3:
                        rejected.append({"field": fld, "value": tok, "observed_source_ref": ev_id, "reference_knowledge_id": rid, "reason": "OVERBROAD_OR_GENERIC_TOKEN"})
                        continue
                    if tok.lower() not in val_low:
                        rejected.append({"field": fld, "value": tok, "observed_source_ref": ev_id, "reference_knowledge_id": rid, "reason": "NOT_ENTAILED_BY_OBSERVED_EVENT"})
                        continue
                    key = (fld, "contains", tok.lower(), ev_id, rid)
                    if key not in seen_keys:
                        seen_keys.add(key)
                        supp_strength = "LITERAL_REFERENCE_SUPPORT" if is_substantive else "LEXICAL_REFERENCE_MENTION_ONLY"
                        hypotheses.append(
                            BehavioralHypothesisCandidate(
                                candidate_id=_stable_id("beh", {"f": fld, "o": "contains", "v": tok, "e": ev_id, "r": rid}),
                                logsource_category=logsource_category,
                                field=fld,
                                operator="contains",
                                value=tok,
                                observed_source_ref=ev_id,
                                observed_source_span=f'{fld} = "{val_str}"',
                                reference_knowledge_id=rid,
                                support_strength=supp_strength,
                                verification_status="ELIGIBLE",
                                semantic_justification=f"Behavioral token '{tok}' in {fld} is entailed by '{ev_id}' and literally corroborated by substantive reference '{rid}' ({supp_strength}).",
                                verification_requirements=["MUST_PAIR_WITH_IMAGE_PREDICATE_IN_SAME_OBSERVATION"],
                                scope_and_limitations="Token substring match; requires conjunction with Image or secondary target constraint to limit false positives.",
                            )
                        )

            # 3. Semantic reference support (when observed CLI flag has no literal reference match, record PENDING_REVIEW hypothesis if substantive semantic reference exists)
            if fld == "CommandLine" and not any(h.field == "CommandLine" and h.observed_source_ref == ev_id for h in hypotheses):
                obs_cli_toks = _extract_reference_tokens(val_str)
                obs_cli_toks = [t for t in obs_cli_toks if t.lower() != obs_exe and t.lower() not in GENERIC_FORBIDDEN_TOKENS]
                sem_refs = [
                    (
                        str(ref.get("evidence_id") or ref.get("node_id") or ""),
                        _sanitize_reference_text_for_tokens(str(ref.get("canonical_text") or ref.get("description") or "")),
                    )
                    for ref in reference_records
                    if str(ref.get("evidence_id") or ref.get("node_id") or "")
                    and _has_substantive_behavioral_context(_sanitize_reference_text_for_tokens(str(ref.get("canonical_text") or ref.get("description") or "")))
                    and (not obs_exe or obs_exe.replace(".exe", "") in _sanitize_reference_text_for_tokens(str(ref.get("canonical_text") or ref.get("description") or "")).lower())
                ]
                if obs_cli_toks and sem_refs:
                    sem_rid = sem_refs[0][0]
                    tok = obs_cli_toks[0]
                    key = (fld, "contains", tok.lower(), ev_id, sem_rid)
                    if key not in seen_keys:
                        seen_keys.add(key)
                        unverified_hypotheses.append(
                            BehavioralHypothesisCandidate(
                                candidate_id=_stable_id("beh", {"f": fld, "o": "contains", "v": tok, "e": ev_id, "r": sem_rid}),
                                logsource_category=logsource_category,
                                field=fld,
                                operator="contains",
                                value=tok,
                                observed_source_ref=ev_id,
                                observed_source_span=f'{fld} = "{val_str}"',
                                reference_knowledge_id=sem_rid,
                                support_strength="UNVERIFIED_BEHAVIORAL_HYPOTHESIS",
                                verification_status="PENDING_REVIEW",
                                semantic_justification=f"Observed flag '{tok}' lacks literal reference repetition; semantically associated with '{sem_rid}' and held PENDING_REVIEW.",
                                verification_requirements=["REQUIRES_HUMAN_OR_LITERAL_VERIFICATION", "MUST_PAIR_WITH_IMAGE_PREDICATE_IN_SAME_OBSERVATION"],
                                scope_and_limitations="Unverified semantic association; cannot be accepted by C0 V2 or DetectionSpecValidator without independent verification.",
                            )
                        )

    return GselV2GroundingBundle(
        logsource_category=logsource_category,
        observed_facts=observed_records,
        schema_constraints=schema_constraints,
        reference_guidance=reference_records,
        behavioral_hypotheses=hypotheses,
        unverified_semantic_hypotheses=unverified_hypotheses,
        rejected_candidates=rejected,
    )


def count_unique_normalized_predicates(candidates: List[BehavioralHypothesisCandidate]) -> int:
    """Count distinct normalized predicates (logsource, field, operator, lowercase value) across candidate records."""
    return len({(c.logsource_category, c.field, c.operator, c.value.lower().strip()) for c in candidates})


def materialize_gsel_v2_candidates(
    *,
    ticket_id: str,
    evidence_bundle_id: str,
    title: str,
    detection_objective: str,
    logsource_category: str,
    selected_candidate_ids: List[str],
    condition: str,
    gsel_bundle: GselV2GroundingBundle,
) -> Dict[str, Any]:
    """Deterministically materialize a DetectionSpecification dict from admitted GSEL V2 candidates."""
    by_id = {h.candidate_id: h for h in gsel_bundle.behavioral_hypotheses}
    if not selected_candidate_ids:
        return {"status": "REJECTED_EMPTY_SELECTION", "errors": ["No GSEL V2 candidates selected."], "spec_dict": None}

    unknown = [cid for cid in selected_candidate_ids if cid not in by_id]
    if unknown:
        return {"status": "REJECTED_UNKNOWN_CANDIDATE", "errors": [f"Unknown GSEL V2 candidate(s): {unknown}"], "spec_dict": None}

    if logsource_category != gsel_bundle.logsource_category:
        return {"status": "REJECTED_LOGSOURCE_MISMATCH", "errors": [f"Logsource '{logsource_category}' != '{gsel_bundle.logsource_category}'"], "spec_dict": None}

    selections: List[Dict[str, Any]] = []
    for cid in selected_candidate_ids:
        cand = by_id[cid]
        selections.append({
            "selection_id": cand.candidate_id,
            "field": cand.field,
            "operator": cand.operator,
            "value": cand.value,
            "evidence_ids": [cand.observed_source_ref, cand.reference_knowledge_id],
        })

    all_eids = sorted({eid for sel in selections for eid in sel["evidence_ids"]})
    req_fields = sorted({sel["field"] for sel in selections})
    spec_dict = {
        "ticket_id": ticket_id,
        "evidence_bundle_id": evidence_bundle_id,
        "title": title,
        "detection_objective": detection_objective,
        "log_source": {"category": logsource_category, "product": "windows"},
        "required_fields": req_fields,
        "selection_conditions": selections,
        "condition": condition,
        "evidence_ids": all_eids,
        "validated_confidence": 0.0,
        "attack_techniques": [],
        "rationale": "GSEL V2 source-backed behavioral hypothesis selection.",
        "limitations": ["Requires researcher review and held-out validation."],
    }
    return {"status": "MATERIALIZED", "errors": [], "spec_dict": spec_dict}
