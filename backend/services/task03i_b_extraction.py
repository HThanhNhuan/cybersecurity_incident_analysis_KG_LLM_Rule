"""Task 03I-B: Generalizable Evidence-Grounded Typed Behavioral Candidate Extraction.

Isolated, separately versioned experimental module. Preserves Task 03E, Task 03F,
Task 03G, Task 03H, and Task 03I-A modules bit-for-bit untouched.

Distinguishes actor identity from target/argument identity using field and
contextual argument-position roles, never executable-name exceptions.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Set, Tuple

from backend.detection_spec.gsel_v2 import ALLOWED_LOGSOURCE_FIELDS, BehavioralHypothesisCandidate, GselV2GroundingBundle
from backend.services.task03e_recovery import (
    GENERIC_FORBIDDEN_TOKENS,
    _PROSE_STOPWORDS,
    _has_substantive_behavioral_context,
    _sanitize_reference_text_for_tokens,
    _stable_id,
    _token_entailed_in_field,
    extract_task03e_tokens,
)

TASK03I_B_VERSION = "task03i_b_extraction_v1"

_TARGET_EXE_RE = re.compile(r"\b[A-Za-z0-9_.-]+\.exe\b", re.IGNORECASE)


def _is_argument_token_in_commandline(tok_low: str, cmd_low: str, obs_exe_low: str) -> bool:
    """Verify tok_low appears in CommandLine as an argument/target, not solely as the actor argv[0]."""
    if not tok_low or not cmd_low:
        return False
    if obs_exe_low and tok_low in (obs_exe_low, obs_exe_low.replace(".exe", "")):
        return False
    # Split argv[0] (quoted or unquoted leading token) from remaining argument string
    stripped = cmd_low.lstrip()
    if stripped.startswith('"'):
        end_q = stripped.find('"', 1)
        rest = stripped[end_q + 1 :] if end_q != -1 else ""
    elif stripped.startswith("'"):
        end_q = stripped.find("'", 1)
        rest = stripped[end_q + 1 :] if end_q != -1 else ""
    else:
        parts = stripped.split(None, 1)
        rest = parts[1] if len(parts) > 1 else ""
    return bool(re.search(rf"(?:^|[\s\"'\\/=:,]){re.escape(tok_low)}(?=$|[\s\"'\\/:,;])", rest))


def extract_task03i_b_tokens(
    reference_text: str,
    *,
    observed_commandline: str = "",
) -> List[str]:
    """Extend Task 03E token extraction with generalizable target/argument .exe tokens."""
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


def build_task03i_b_candidates(
    *,
    logsource_category: str,
    detection_objective: str,
    observed_records: List[Dict[str, Any]],
    reference_records: List[Dict[str, Any]],
) -> GselV2GroundingBundle:
    """Generalizable typed candidate construction distinguishing actor vs. target/argument roles."""
    allowed_fields = ALLOWED_LOGSOURCE_FIELDS.get(logsource_category, set())
    schema_constraints = {
        "task03i_b_version": TASK03I_B_VERSION,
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
                            semantic_justification=f"Actor executable suffix '{exe_suffix}' entailed by '{ev_id}' and corroborated by '{ref_id}' ({supp}).",
                            verification_requirements=["MUST_PAIR_WITH_COMMAND_OR_TARGET_PREDICATE"],
                            scope_and_limitations="Matches actor executable basename; requires behavioral/target predicate.",
                        ))
                continue

            for rid, _, clean_rtxt, is_sub in sanitized_refs:
                ref_toks = extract_task03i_b_tokens(clean_rtxt, observed_commandline=obs_cmd if fld == "CommandLine" else "")
                for tok in ref_toks:
                    tl = tok.lower()
                    if fld == "CommandLine":
                        if obs_exe and tl in (obs_exe, obs_exe.replace(".exe", "")):
                            continue
                        if tl.endswith(".exe") and not _is_argument_token_in_commandline(tl, val_low, obs_exe):
                            rejected.append({"field": fld, "value": tok, "observed_source_ref": ev_id, "reference_knowledge_id": rid, "reason": "NOT_IN_ARGUMENT_POSITION"})
                            continue
                    if not _token_entailed_in_field(tok, fld, val_low):
                        rejected.append({"field": fld, "value": tok, "observed_source_ref": ev_id, "reference_knowledge_id": rid, "reason": "NOT_ENTAILED_BY_OBSERVED_EVENT"})
                        continue
                    key = (fld, "contains", tl, ev_id, rid)
                    if key not in seen_keys:
                        seen_keys.add(key)
                        supp = "LITERAL_REFERENCE_SUPPORT" if is_sub else "LEXICAL_REFERENCE_MENTION_ONLY"
                        role_desc = "target/argument executable" if tl.endswith(".exe") else "behavioral marker"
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
                            semantic_justification=f"{role_desc.capitalize()} '{tok}' in {fld} entailed by '{ev_id}' and corroborated by '{rid}' ({supp}).",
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
