"""Independent deterministic SourceClauseInventory builder (E3-04-R1 IMP-03 & IMP-04)."""

from __future__ import annotations

import re
from typing import Any, Dict, List, Tuple

from backend.research_extension.e3_mech01.contracts import (
    ClauseKind,
    CoreTier,
    RepresentationType,
    SourceClauseInventory,
    SourceClauseRecord,
)

_NEGATION_OR_UNCERTAIN_RE = re.compile(
    r"\b(?:no|not|never|without|no\s+evidence|unconfirmed|may|might|could|should|recommend|if\s+observed)\b",
    re.IGNORECASE,
)
_META_LINE_RE = re.compile(r"^\s*(?:platform|logsource|logsource_category|category)\s*[:=]", re.IGNORECASE)
_CLI_FLAG_VAL_RE = re.compile(r"(?:^|\s)(-[A-Za-z][A-Za-z0-9_-]*|/[A-Za-z][A-Za-z0-9_-]*)\s+([^\s\"']+|\"[^\"]+\"|'[^']+')")
_URL_RE = re.compile(r"https?://[^\s\"']+", re.IGNORECASE)
_WIN_PATH_RE = re.compile(r"[A-Za-z]:\\[^\s\"']+|\\\\[^\s\"']+", re.IGNORECASE)
_REG_KEY_RE = re.compile(r"\b(?:HKLM|HKCU|HKCR|HKU|HKEY_[A-Z_]+)\\[^\s\"']+", re.IGNORECASE)
_EXEC_RE = re.compile(r"\b[A-Za-z0-9_.-]+\.(?:exe|dll|ps1|vbs|bat|hta|sct)\b", re.IGNORECASE)
_DOMAIN_RE = re.compile(r"\b(?:[a-z0-9-]{3,}\.)+(?:com|net|org|io|biz|info|xyz|top|ru|cn)\b", re.IGNORECASE)


def _is_structured_obs(obs: Dict[str, Any]) -> bool:
    return obs.get("source_kind") == "STRUCTURED_TELEMETRY" or obs.get("origin") == "ST1_RAW_TELEMETRY"


def _extract_obligation_tokens(text: str) -> List[str]:
    tokens: List[str] = []
    for m in _EXEC_RE.finditer(text):
        t = m.group(0).strip()
        if t.lower() not in [x.lower() for x in tokens]:
            tokens.append(t)
    for m in _CLI_FLAG_VAL_RE.finditer(text):
        v = m.group(2).strip().strip("\"'")
        phrase = f"{m.group(1).strip()} {v}"
        if phrase.lower() not in [x.lower() for x in tokens]:
            tokens.append(phrase)
    for rx in (_URL_RE, _WIN_PATH_RE, _REG_KEY_RE, _DOMAIN_RE):
        for m in rx.finditer(text):
            t = m.group(0).strip().rstrip(".,;")
            if t.lower() not in [x.lower() for x in tokens]:
                tokens.append(t)
    return tokens


def _infer_rep_hint(text: str) -> RepresentationType:
    if _CLI_FLAG_VAL_RE.search(text):
        return RepresentationType.ORDERED_PHRASE
    if _URL_RE.search(text) or _WIN_PATH_RE.search(text) or _REG_KEY_RE.search(text):
        return RepresentationType.ORDERED_PHRASE
    return RepresentationType.ATOMIC_PREDICATE


def _split_clauses(raw_desc: str) -> List[Tuple[int, int, str]]:
    """Segment by lines and explicit multi-behavior delimiters without breaking paths/URLs/filenames."""
    segments: List[Tuple[int, int, str]] = []
    pos = 0
    for line in raw_desc.splitlines(keepends=True):
        line_stripped = line.strip()
        if not line_stripped:
            pos += len(line)
            continue
        # Split on '; ' or '. ' followed by whitespace + capital letter (outside URLs/paths)
        sub_parts = re.split(r"(?:;\s+|(?<!\.\w)(?<=\.)\s+(?=[A-Z]))", line_stripped)
        cursor = 0
        line_base = pos + line.find(line_stripped)
        for sp in sub_parts:
            sp_s = sp.strip()
            if not sp_s:
                continue
            rel = line_stripped.find(sp_s, cursor)
            if rel < 0:
                rel = cursor
            segments.append((line_base + rel, line_base + rel + len(sp_s), sp_s))
            cursor = rel + len(sp_s)
        pos += len(line)
    if not segments and raw_desc.strip():
        segments = [(0, len(raw_desc.strip()), raw_desc.strip())]
    return segments


def build_source_clause_inventory(
    *,
    ticket_dict: Dict[str, Any],
    observed_records: List[Dict[str, Any]],
) -> SourceClauseInventory:
    """Build an independent source-clause inventory strictly from authorized ticket inputs."""
    case_id = str(ticket_dict.get("case_id") or "UNKNOWN_CASE")
    raw_desc = str(ticket_dict.get("description") or ticket_dict.get("title") or "")
    clauses: List[SourceClauseRecord] = []
    ambiguity_notes: List[str] = []

    raw_segments = _split_clauses(raw_desc)

    for idx, (s, e, seg) in enumerate(raw_segments, 1):
        sc_id = f"SC-{idx:02d}"
        ob_tokens = _extract_obligation_tokens(seg)

        if _META_LINE_RE.match(seg):
            c_kind = ClauseKind.METADATA_HEADER
            uncertain = False
            tier = CoreTier.OPTIONAL_DETAIL
            rep_hint = RepresentationType.ATOMIC_PREDICATE
        elif _NEGATION_OR_UNCERTAIN_RE.search(seg):
            c_kind = ClauseKind.NEGATED_OR_UNCERTAIN
            uncertain = True
            tier = CoreTier.OPTIONAL_DETAIL
            rep_hint = RepresentationType.ATOMIC_PREDICATE
            ambiguity_notes.append(f"{sc_id}: contains negation or uncertainty cue")
        elif ob_tokens:
            c_kind = ClauseKind.OBSERVABLE_BEHAVIOR
            uncertain = False
            tier = CoreTier.CORE_MANDATORY
            rep_hint = _infer_rep_hint(seg)
        else:
            c_kind = ClauseKind.NON_OBSERVABLE_CONTEXT
            uncertain = False
            tier = CoreTier.OPTIONAL_DETAIL
            rep_hint = RepresentationType.ATOMIC_PREDICATE
            ambiguity_notes.append(f"{sc_id}: non-observable or context-only narrative")

        role_hints: List[str] = []
        if _EXEC_RE.search(seg):
            role_hints.append("ACTOR")
        if _CLI_FLAG_VAL_RE.search(seg):
            role_hints.append("ACTION")
        if _URL_RE.search(seg) or _WIN_PATH_RE.search(seg) or _REG_KEY_RE.search(seg) or _DOMAIN_RE.search(seg):
            role_hints.append("TARGET")

        # Observation-specific linkage: only link observations that actually share behavioral tokens with this clause
        linked_obs_ids: List[str] = []
        linked_structured = False
        seg_low = seg.lower()
        for oi, obs in enumerate(observed_records, 1):
            oid = str(obs.get("evidence_id") or obs.get("observation_id") or "")
            if not oid:
                continue
            nf = obs.get("normalized_fields") or {}
            nf_vals = " ".join(str(v) for v in nf.values()).lower()
            matched = any(tok.lower() in nf_vals for tok in ob_tokens) if ob_tokens else False
            if not matched and ob_tokens:
                # Check basename overlap for Windows paths/executables
                matched = any(tok.split("\\")[-1].lower() in nf_vals for tok in ob_tokens if len(tok.split("\\")[-1]) >= 4)
            if matched and c_kind == ClauseKind.OBSERVABLE_BEHAVIOR:
                linked_obs_ids.append(oid)
                if _is_structured_obs(obs):
                    linked_structured = True

        if c_kind != ClauseKind.OBSERVABLE_BEHAVIOR:
            auth_status = "NON_OBSERVABLE_OR_CONTEXT"
            linkage_reason = "Clause is metadata, negated, or non-observable context."
        elif linked_obs_ids and linked_structured:
            auth_status = "AUTHORIZED_STRUCTURED"
            linkage_reason = f"Linked to structured observation(s): {', '.join(linked_obs_ids)}"
        elif linked_obs_ids:
            auth_status = "AUTHORIZED_NARRATIVE_UNVERIFIED"
            linkage_reason = f"Linked only to non-structured observation(s): {', '.join(linked_obs_ids)}"
            ambiguity_notes.append(f"{sc_id}: linked observation lacks STRUCTURED_TELEMETRY provenance")
        else:
            auth_status = "UNBOUND"
            linkage_reason = "No matching observation found for clause obligations."
            ambiguity_notes.append(f"{sc_id}: observable clause has no matching observation binding")

        clauses.append(
            SourceClauseRecord(
                source_clause_id=sc_id,
                source_doc_id=case_id,
                char_span=[s, e],
                raw_clause_text=seg,
                clause_kind=c_kind,
                observation_ids=linked_obs_ids,
                role_hints=role_hints,
                obligation_tokens=ob_tokens,
                linkage_reason=linkage_reason,
                authorization_status=auth_status,
                uncertainty_or_negation=uncertain,
                core_tier_hint=tier,
                required_representation_hint=rep_hint,
            )
        )

    obs_clauses = [c for c in clauses if c.clause_kind == ClauseKind.OBSERVABLE_BEHAVIOR]
    if not observed_records or not obs_clauses or ambiguity_notes:
        inv_status = "INCOMPLETE_OR_AMBIGUOUS"
    else:
        inv_status = "COMPLETE"

    return SourceClauseInventory(
        case_id=case_id,
        clauses=clauses,
        inventory_completeness_status=inv_status,
        ambiguity_notes=ambiguity_notes,
    )
