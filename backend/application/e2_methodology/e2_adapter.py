"""ST-1 / ST-2 / Evidence Fusion -> Retained E2 (task03j_e2_brgdg_v1) Input Adapter.

Strictly preserves legitimate observed facts from ST-1 observables and structured
telemetry in raw ticket content without fabrication or benchmark substitution,
and preserves FLAT / GRAPH / BOTH provenance from Evidence Fusion.
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional, Tuple

_AUTHORIZED_OBSERVED_FIELDS = {
    "Image",
    "CommandLine",
    "ParentImage",
    "TargetObject",
    "TargetFilename",
    "QueryName",
    "DestinationIp",
    "DestinationPort",
}

_FIELD_ALIASES = {
    "image": "Image",
    "process_image": "Image",
    "process": "Image",
    "commandline": "CommandLine",
    "command_line": "CommandLine",
    "cmdline": "CommandLine",
    "parentimage": "ParentImage",
    "parent_image": "ParentImage",
    "parent_process": "ParentImage",
    "targetobject": "TargetObject",
    "target_object": "TargetObject",
    "registry_key": "TargetObject",
    "targetfilename": "TargetFilename",
    "target_filename": "TargetFilename",
    "file_path": "TargetFilename",
    "queryname": "QueryName",
    "query_name": "QueryName",
    "domain": "QueryName",
    "destinationip": "DestinationIp",
    "destination_ip": "DestinationIp",
    "dst_ip": "DestinationIp",
    "destinationport": "DestinationPort",
    "destination_port": "DestinationPort",
    "dst_port": "DestinationPort",
}

_HYPOTHETICAL_OR_REC_RE = re.compile(
    r"\b(?:should|recommend|recommended|consider|could|may|might|hypothetical|"
    r"if\s+observed|would\s+indicate|monitor\s+for|hunt\s+for|look\s+for)\b",
    re.IGNORECASE,
)
_REFERENCE_OR_DOC_RE = re.compile(
    r"(?:\be\.g\.(?:\s*,)?|\bfor\s+example\b|\bsuch\s+as\b|\bsimilar\s+to\b|"
    r"\bassociated\s+with\b|\bcommonly\s+abused\b|\bknown\s+to\s+use\b|\breference\s*[:\-]|"
    r"\bsee\s+also\b|\ba\s+reference\s+to\b|\breference\s+to\b|\bis\s+a\s+reference\b|"
    r"\bin\s+(?:a\s+|the\s+)?report\b|\bin\s+(?:the\s+)?documentation\b|\bdocumentation\s*[:\-]|"
    r"\bfilename\s+in\s+documentation\b|\bmentioned\s+in\b|\bdocumented\s+in\b|\bdescribed\s+in\b|"
    r"\badvisory\b|\bwhitepaper\b|\bticket\s+notes\b)",
    re.IGNORECASE,
)
_MISSING_EVIDENCE_RE = re.compile(
    r"\b(?:no\s+evidence(?:\s+that|\s+of)?|lack\s+of\s+evidence|absence\s+of|"
    r"unconfirmed|not\s+confirmed|no\s+indication\s+of)\b",
    re.IGNORECASE,
)
_PRE_NEGATION_RE = re.compile(
    r"\b(?:no|not|never|without|neither|nor|no\s+sign\s+of|failed\s+to\s+observe)\b",
    re.IGNORECASE,
)
_POST_NEGATION_RE = re.compile(
    r"\b(?:was\s+not|were\s+not|did\s+not|has\s+not|have\s+not|wasn't|weren't|didn't|"
    r"not\s+observed|not\s+executed|not\s+detected|not\s+seen|not\s+found|"
    r"never\s+executed|never\s+observed)\b",
    re.IGNORECASE,
)
_OBSERVED_EXEC_RE = re.compile(
    r"\b(?:observed|executed|execution|launched|spawned|invoked|ran|running|"
    r"started|created|triggered|detected|process\s+creation|command\s+line)\b",
    re.IGNORECASE,
)
_OTHER_EXE_RE = re.compile(r"\b[A-Za-z0-9_.-]+\.exe\b", re.IGNORECASE)
_CLAUSE_SPLIT_RE = re.compile(r"(?:\n+|;\s*|,\s+(?:but|while|whereas|however|although)\s+|\s+(?:while|whereas)\s+)", re.IGNORECASE)


def _basename_lower(path_or_name: str) -> str:
    s = (path_or_name or "").strip().replace("\\", "/")
    return s.rsplit("/", 1)[-1].lower()


def _resolve_target_mention_context(raw_content: str, ob_val: str, char_span: Any) -> Dict[str, Any]:
    """Verify source span or locate unique mention and extract its local sub-clause."""
    text = raw_content or ""
    val = (ob_val or "").strip()
    if not text or not val:
        return {"status": "NOT_FOUND", "span": None, "span_verified": False, "clause": "", "rel_start": 0, "rel_end": 0}

    start, end = -1, -1
    if char_span is not None:
        if isinstance(char_span, (list, tuple)) and len(char_span) == 2:
            try:
                s, e = int(char_span[0]), int(char_span[1])
                if 0 <= s < e <= len(text) and text[s:e].lower() == val.lower():
                    start, end = s, e
                    span_verified = True
                else:
                    return {
                        "status": "INVALID_OR_MISMATCHED_SPAN",
                        "span": [s, e],
                        "span_verified": False,
                        "clause": "",
                        "rel_start": 0,
                        "rel_end": 0,
                    }
            except (TypeError, ValueError):
                return {"status": "INVALID_OR_MISMATCHED_SPAN", "span": None, "span_verified": False, "clause": "", "rel_start": 0, "rel_end": 0}
        else:
            return {"status": "INVALID_OR_MISMATCHED_SPAN", "span": None, "span_verified": False, "clause": "", "rel_start": 0, "rel_end": 0}
    else:
        span_verified = False
        pattern = re.compile(rf"(?<![A-Za-z0-9_]){re.escape(val)}(?![A-Za-z0-9_])", re.IGNORECASE)
        matches = list(pattern.finditer(text))
        if not matches:
            return {"status": "NOT_FOUND", "span": None, "span_verified": False, "clause": "", "rel_start": 0, "rel_end": 0}
        if len(matches) > 1:
            return {
                "status": "AMBIGUOUS_MULTIPLE_OCCURRENCES",
                "span": None,
                "span_verified": False,
                "clause": "",
                "rel_start": 0,
                "rel_end": 0,
                "occurrence_count": len(matches),
            }
        start, end = matches[0].start(), matches[0].end()

    # Bound left/right to sentence and contrast/clause delimiters without splitting "e.g."
    left = 0
    for m in _CLAUSE_SPLIT_RE.finditer(text, 0, start):
        left = max(left, m.end())
    dot_pos = text.rfind(". ", 0, start)
    if dot_pos >= 0 and not text[max(0, dot_pos - 3):dot_pos + 1].lower().endswith("e.g."):
        left = max(left, dot_pos + 2)

    right = len(text)
    m_right = _CLAUSE_SPLIT_RE.search(text, end)
    if m_right:
        right = min(right, m_right.start())
    dot_right = text.find(". ", end)
    if dot_right >= 0:
        right = min(right, dot_right)

    clause = text[left:right].strip()
    leading_ws = len(text[left:right]) - len(text[left:right].lstrip())
    rel_start = max(0, start - (left + leading_ws))
    rel_end = max(rel_start, end - (left + leading_ws))
    return {
        "status": "VERIFIED_SPAN" if span_verified else "UNIQUE_TEXT_MATCH",
        "span": [start, end],
        "span_verified": span_verified,
        "clause": clause,
        "rel_start": rel_start,
        "rel_end": rel_end,
    }


def _classify_executable_name_observation(
    *,
    ob_val: str,
    ob_d: Dict[str, Any],
    ob_role: str,
    ob_tags: set[str],
    raw_content: str,
) -> Tuple[bool, str, str, Dict[str, Any]]:
    """Classify whether an ST-1 executable_name observable is authorized as observed Image.

    Distinguishes affirmatively reported target execution from negated execution,
    missing evidence, hypothetical/recommendation, reference/documentation mentions,
    execution of another executable, invalid/missing spans, and ambiguous indicators.
    """
    span_info = _resolve_target_mention_context(raw_content, ob_val, ob_d.get("char_span"))
    if "negated_observation" in ob_tags:
        return False, "NEGATED_OBSERVATION", "NEGATED_OBSERVATION_TAG", span_info

    st = span_info["status"]
    if st in ("INVALID_OR_MISMATCHED_SPAN", "NOT_FOUND", "AMBIGUOUS_MULTIPLE_OCCURRENCES"):
        reason_map = {
            "INVALID_OR_MISMATCHED_SPAN": "INVALID_OR_MISMATCHED_SOURCE_SPAN",
            "NOT_FOUND": "TARGET_MENTION_NOT_FOUND_IN_TEXT",
            "AMBIGUOUS_MULTIPLE_OCCURRENCES": "AMBIGUOUS_MULTIPLE_OCCURRENCES_WITHOUT_SPAN",
        }
        return False, st, reason_map[st], span_info

    ctx = span_info["clause"]
    rel_s, rel_e = span_info["rel_start"], span_info["rel_end"]
    pre_ctx = ctx[:rel_s]
    post_ctx = ctx[rel_e:]

    if _MISSING_EVIDENCE_RE.search(ctx):
        return False, "MISSING_EVIDENCE", "MISSING_EVIDENCE_CONTEXT", span_info
    if _PRE_NEGATION_RE.search(pre_ctx) or _POST_NEGATION_RE.search(post_ctx):
        return False, "NEGATED_EXECUTION", "TARGET_NEGATED_IN_CLAUSE", span_info
    if _HYPOTHETICAL_OR_REC_RE.search(ctx):
        return False, "HYPOTHETICAL_OR_RECOMMENDATION", "NON_EXECUTED_HYPOTHETICAL_OR_RECOMMENDATION_CONTEXT", span_info
    if _REFERENCE_OR_DOC_RE.search(ctx):
        return False, "REFERENCE_OR_DOCUMENTATION_MENTION", "REFERENCE_OR_DOCUMENTATION_CONTEXT", span_info

    # Check if another executable in the same sub-clause owns the execution verb
    other_exes = [m for m in _OTHER_EXE_RE.finditer(ctx) if m.group(0).lower() != ob_val.lower()]
    if other_exes:
        exec_matches = list(_OBSERVED_EXEC_RE.finditer(ctx))
        if exec_matches:
            target_dist = min(abs(em.start() - rel_s) for em in exec_matches)
            other_dist = min(abs(em.start() - ox.start()) for em in exec_matches for ox in other_exes)
            if other_dist < target_dist and not _OBSERVED_EXEC_RE.search(ctx[max(0, rel_s - 25):min(len(ctx), rel_e + 25)]):
                return False, "OTHER_EXECUTABLE_EXECUTION", "EXECUTION_BOUND_TO_OTHER_EXECUTABLE", span_info

    if ob_role in {"ACTOR", "TARGET", "PROCESS", "EXECUTED"} or "observed_execution" in ob_tags or "process_image" in ob_tags:
        return True, "EXPLICIT_OBSERVED_EXECUTION", f"AUTHORIZED_ROLE_{ob_role or 'TAGGED'}", span_info

    if _OBSERVED_EXEC_RE.search(ctx):
        return True, "EXPLICIT_OBSERVED_BEHAVIOR", "EXPLICIT_TARGET_EXECUTION_CONTEXT", span_info

    return False, "AMBIGUOUS_INDICATOR", "AMBIGUOUS_INDICATOR_WITHOUT_EXECUTION_CONTEXT", span_info


_KV_LINE_RE = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*[:=]\s*(.+?)\s*$")


def _extract_structured_telemetry_from_text(raw_text: str) -> Tuple[Dict[str, str], Optional[str], Optional[str]]:
    """Extract only explicitly present telemetry key-value fields, platform, and logsource."""
    fields: Dict[str, str] = {}
    explicit_platform: Optional[str] = None
    explicit_logsource: Optional[str] = None

    text = (raw_text or "").strip()
    if not text:
        return fields, explicit_platform, explicit_logsource

    # 1. Try JSON object if raw_text is JSON
    if text.startswith("{") and text.endswith("}"):
        try:
            obj = json.loads(text)
            if isinstance(obj, dict):
                for k, v in obj.items():
                    if v is None:
                        continue
                    kl = str(k).strip().lower()
                    if kl == "platform":
                        explicit_platform = str(v).strip().lower()
                    elif kl in ("logsource", "logsource_category", "category"):
                        explicit_logsource = str(v).strip().lower()
                    elif kl in _FIELD_ALIASES:
                        fields[_FIELD_ALIASES[kl]] = str(v).strip()
                    elif str(k).strip() in _AUTHORIZED_OBSERVED_FIELDS:
                        fields[str(k).strip()] = str(v).strip()
        except Exception:
            pass

    # 2. Parse explicit Key: Value or Key=Value lines
    for line in text.splitlines():
        m = _KV_LINE_RE.match(line)
        if not m:
            continue
        raw_k, raw_v = m.group(1).strip(), m.group(2).strip().strip("\"'")
        kl = raw_k.lower()
        if kl == "platform" and raw_v:
            explicit_platform = raw_v.lower()
        elif kl in ("logsource", "logsource_category", "category") and raw_v:
            explicit_logsource = raw_v.lower()
        elif kl in _FIELD_ALIASES and raw_v:
            fields[_FIELD_ALIASES[kl]] = raw_v
        elif raw_k in _AUTHORIZED_OBSERVED_FIELDS and raw_v:
            fields[raw_k] = raw_v

    return fields, explicit_platform, explicit_logsource


def _infer_logsource_and_platform(
    *,
    fields: Dict[str, str],
    explicit_platform: Optional[str],
    explicit_logsource: Optional[str],
) -> Tuple[str, str]:
    """Ground platform and logsource_category without silently defaulting unknown to Windows."""
    logsource = explicit_logsource or "unknown"
    if logsource == "unknown" and fields:
        if "TargetObject" in fields:
            logsource = "registry_event"
        elif "TargetFilename" in fields:
            logsource = "file_event"
        elif "QueryName" in fields:
            logsource = "dns_query"
        elif "DestinationIp" in fields or "DestinationPort" in fields:
            logsource = "network_connection"
        elif "Image" in fields or "CommandLine" in fields or "ParentImage" in fields:
            logsource = "process_creation"

    platform = explicit_platform or "unknown"
    if platform == "unknown":
        img = (fields.get("Image") or "") + " " + (fields.get("ParentImage") or "") + " " + (fields.get("TargetObject") or "")
        if "\\" in img or ".exe" in img.lower() or "hklm" in img.lower() or "hkcu" in img.lower():
            platform = "windows"
        elif img.strip().startswith("/"):
            platform = "linux"

    return platform, logsource


def _resolve_enriched_observables(enriched_ticket: Any) -> Dict[str, Any]:
    """Resolve observables from EnrichedSecurityTicket with explicit precedence.

    Precedence:
    1. Direct `enriched_ticket.observables` (authoritative application EnrichedSecurityTicket contract).
    2. Nested `enriched_ticket.ticket.observables` (legacy/fixture fallback).
    Never silently merges conflicting direct and nested collections.
    """
    has_direct = hasattr(enriched_ticket, "observables")
    direct_val = getattr(enriched_ticket, "observables", None) if has_direct else None

    nested_ticket = getattr(enriched_ticket, "ticket", None)
    has_nested = nested_ticket is not None and hasattr(nested_ticket, "observables")
    nested_val = getattr(nested_ticket, "observables", None) if has_nested else None

    direct_present = direct_val is not None
    nested_present = nested_val is not None
    collection_conflict = bool(direct_present and nested_present)

    if direct_present:
        obs_list = list(direct_val)
        return {
            "observables": obs_list,
            "observable_source": "DIRECT_ENRICHED_TICKET",
            "collection_present": True,
            "collection_empty": len(obs_list) == 0,
            "collection_conflict": collection_conflict,
            "direct_count": len(obs_list),
            "nested_count": len(list(nested_val)) if nested_present else None,
        }
    if nested_present:
        obs_list = list(nested_val)
        return {
            "observables": obs_list,
            "observable_source": "NESTED_TICKET_FALLBACK",
            "collection_present": True,
            "collection_empty": len(obs_list) == 0,
            "collection_conflict": False,
            "direct_count": None,
            "nested_count": len(obs_list),
        }
    return {
        "observables": [],
        "observable_source": "MISSING_COLLECTION",
        "collection_present": False,
        "collection_empty": True,
        "collection_conflict": False,
        "direct_count": None,
        "nested_count": None,
    }


def adapt_application_to_e2_inputs(
    *,
    ticket: Any,
    enriched_ticket: Any,
    bundle: Any,
) -> Dict[str, Any]:
    """Adapt ST-1/ST-2 EnrichedSecurityTicket and FusedEvidenceBundle to E2 inputs."""
    raw_content = getattr(ticket, "raw_content", "") or ""
    parsed_fields, explicit_platform, explicit_logsource = _extract_structured_telemetry_from_text(raw_content)

    # Resolve ST-1/ST-2 observables with explicit precedence without fabricating fields
    obs_resolution = _resolve_enriched_observables(enriched_ticket)
    raw_obs = obs_resolution["observables"]
    obs_records: List[Dict[str, Any]] = []
    merged_fields = dict(parsed_fields)
    obs_alias_to_source: Dict[str, str] = {}
    retained_observables: List[Dict[str, Any]] = []
    non_authorized_observables: List[Dict[str, Any]] = []
    dropped_observables: List[Dict[str, Any]] = []
    field_conflicts: List[Dict[str, Any]] = []
    observable_decisions: List[Dict[str, Any]] = []
    obs_counter = 1

    if parsed_fields:
        obs_alias = f"OBS-{obs_counter:02d}"
        obs_counter += 1
        src_ref = f"OBS-TKT-{getattr(ticket, 'ticket_id', '1')}"
        obs_alias_to_source[obs_alias] = src_ref
        obs_records.append(
            {
                "evidence_id": obs_alias,
                "normalized_fields": parsed_fields,
                "raw_text": raw_content,
                "origin": "ST1_RAW_TELEMETRY",
                "source_kind": "STRUCTURED_TELEMETRY",
                "authorization_decision": "AUTHORIZED",
                "authorization_reason": "EXPLICIT_STRUCTURED_TELEMETRY_KEY_VALUE",
                "normalization_decision": "VERBATIM_STRUCTURED_TELEMETRY",
                "source_observation_ref": src_ref,
            }
        )

    for idx, ob in enumerate(raw_obs, 1):
        ob_d = ob.model_dump() if hasattr(ob, "model_dump") else (dict(ob) if isinstance(ob, dict) else {})
        nf = dict(ob_d.get("normalized_fields") or {})
        ob_type = str(ob_d.get("type") or "").strip().lower()
        ob_role = str(ob_d.get("role") or "").strip().upper()
        ob_tags = {str(t).strip().lower() for t in (ob_d.get("tags") or [])}
        ob_val = str(ob_d.get("normalized_value") or ob_d.get("raw_value") or "").strip()
        src_ref = str(ob_d.get("observable_id") or f"OBS-ST1-{idx}")
        drop_reason: Optional[str] = None
        drop_category: str = "NON_AUTHORIZED_OBSERVABLE"
        auth_reason: str = "AUTHORIZED_OBSERVABLE_FIELD"
        norm_decision: str = "PRESERVED_NORMALIZED_FIELDS"
        span_info: Dict[str, Any] = {
            "span": ob_d.get("char_span"),
            "span_verified": False,
        }

        if not nf and ob_val:
            if ob_type in ("domain", "fqdn"):
                # Only map to QueryName when DNS query role/logsource is grounded
                if explicit_logsource == "dns_query" or "dns_query" in ob_tags or "query" in ob_role.lower():
                    nf["QueryName"] = ob_val
                    auth_reason = "GROUNDED_DNS_QUERY_DOMAIN"
                    norm_decision = "MAPPED_TO_QUERY_NAME"
                else:
                    drop_reason = "UNGROUNDED_DOMAIN_WITHOUT_DNS_QUERY_ROLE"
            elif ob_type in ("ipv4", "ipv6"):
                # Only map to DestinationIp when network connection role/logsource is grounded
                if explicit_logsource == "network_connection" or "network_connection" in ob_tags or "destination" in ob_role.lower():
                    nf["DestinationIp"] = ob_val
                    auth_reason = "GROUNDED_NETWORK_DESTINATION_IP"
                    norm_decision = "MAPPED_TO_DESTINATION_IP"
                else:
                    drop_reason = "UNGROUNDED_IP_WITHOUT_NETWORK_DESTINATION_ROLE"
            elif ob_type == "file_path":
                # Do not map file_path to TargetFilename if it is actually a process Image
                is_process_image = (
                    (parsed_fields.get("Image") and ob_val.lower() == parsed_fields["Image"].lower())
                    or (parsed_fields.get("ParentImage") and ob_val.lower() == parsed_fields["ParentImage"].lower())
                    or explicit_logsource == "process_creation"
                    or "process_image" in ob_tags
                )
                if not is_process_image and (explicit_logsource == "file_event" or "file_event" in ob_tags):
                    nf["TargetFilename"] = ob_val
                    auth_reason = "GROUNDED_FILE_EVENT_PATH"
                    norm_decision = "MAPPED_TO_TARGET_FILENAME"
                else:
                    drop_reason = "PROCESS_IMAGE_OR_UNGROUNDED_FILE_PATH"
            elif ob_type == "executable_name":
                eligible, cat, reason, span_info = _classify_executable_name_observation(
                    ob_val=ob_val,
                    ob_d=ob_d,
                    ob_role=ob_role,
                    ob_tags=ob_tags,
                    raw_content=raw_content,
                )
                if eligible:
                    existing_img = merged_fields.get("Image")
                    if existing_img:
                        if _basename_lower(existing_img) == _basename_lower(ob_val):
                            drop_category = "ALREADY_COVERED"
                            drop_reason = "ALREADY_COVERED_BY_EXISTING_IMAGE"
                        else:
                            field_conflicts.append(
                                {
                                    "field": "Image",
                                    "retained_value": existing_img,
                                    "conflicting_value": ob_val,
                                    "source_ref": src_ref,
                                    "resolution": (
                                        "RETAINED_STRUCTURED_TELEMETRY"
                                        if "Image" in parsed_fields
                                        else "RETAINED_FIRST_AUTHORIZED_IMAGE"
                                    ),
                                }
                            )
                            drop_category = "FIELD_CONFLICT"
                            drop_reason = "IMAGE_FIELD_CONFLICT_RETAINED_EXISTING"
                    else:
                        nf["Image"] = ob_val
                        auth_reason = reason
                        norm_decision = "VERBATIM_NARRATIVE_EXECUTABLE_NAME"
                else:
                    drop_category = cat
                    drop_reason = reason
            elif ob_type in _FIELD_ALIASES and ob_type not in ("domain", "fqdn", "ipv4", "ipv6", "file_path"):
                mapped_k = _FIELD_ALIASES[ob_type]
                if mapped_k not in merged_fields:
                    nf[mapped_k] = ob_val
                    auth_reason = f"AUTHORIZED_ALIAS_{ob_type.upper()}"
                    norm_decision = f"MAPPED_TO_{mapped_k}"
                else:
                    drop_category = "ALREADY_COVERED"
                    drop_reason = f"FIELD_{mapped_k}_ALREADY_POPULATED"
            else:
                drop_reason = f"UNSUPPORTED_OBSERVABLE_TYPE_{ob_type or 'UNKNOWN'}"

        # Avoid duplicating identical raw telemetry already captured in OBS-01
        if nf and parsed_fields and all(parsed_fields.get(k) == v for k, v in nf.items()):
            dec_entry = {
                "source_ref": src_ref,
                "observable_type": ob_type,
                "value": ob_val,
                "role": ob_role or None,
                "tags": sorted(ob_tags),
                "char_span": span_info.get("span"),
                "span_verified": bool(span_info.get("span_verified")),
                "authorization_decision": "DEDUPLICATED",
                "authorization_reason": "ALREADY_COVERED_BY_STRUCTURED_TELEMETRY",
                "source_kind": "NARRATIVE_OBSERVABLE",
                "normalization_decision": "DEDUPLICATED_WITH_STRUCTURED_TELEMETRY",
            }
            observable_decisions.append(dec_entry)
            retained_observables.append(
                {
                    "source_ref": src_ref,
                    "observable_type": ob_type,
                    "value": ob_val,
                    "role": ob_role or None,
                    "mapped_fields": dict(nf),
                    "disposition": "DEDUPLICATED_WITH_STRUCTURED_TELEMETRY",
                }
            )
            continue

        for k, v in nf.items():
            if k in _AUTHORIZED_OBSERVED_FIELDS and v and k not in merged_fields:
                merged_fields[k] = str(v)

        if nf:
            obs_alias = f"OBS-{obs_counter:02d}"
            obs_counter += 1
            obs_alias_to_source[obs_alias] = src_ref
            obs_records.append(
                {
                    "evidence_id": obs_alias,
                    "normalized_fields": nf,
                    "raw_text": ob_val or raw_content,
                    "origin": "ST1_OBSERVABLE",
                    "source_kind": "NARRATIVE_OBSERVABLE",
                    "observable_type": ob_type,
                    "char_span": span_info.get("span"),
                    "span_verified": bool(span_info.get("span_verified")),
                    "authorization_decision": "AUTHORIZED",
                    "authorization_reason": auth_reason,
                    "normalization_decision": norm_decision,
                    "source_observation_ref": src_ref,
                }
            )
            observable_decisions.append(
                {
                    "evidence_id": obs_alias,
                    "source_ref": src_ref,
                    "observable_type": ob_type,
                    "value": ob_val,
                    "role": ob_role or None,
                    "tags": sorted(ob_tags),
                    "char_span": span_info.get("span"),
                    "span_verified": bool(span_info.get("span_verified")),
                    "authorization_decision": "AUTHORIZED",
                    "authorization_reason": auth_reason,
                    "source_kind": "NARRATIVE_OBSERVABLE",
                    "normalization_decision": norm_decision,
                }
            )
            retained_observables.append(
                {
                    "evidence_id": obs_alias,
                    "source_ref": src_ref,
                    "observable_type": ob_type,
                    "value": ob_val,
                    "role": ob_role or None,
                    "mapped_fields": dict(nf),
                    "disposition": "PROMOTED_TO_AUTHORIZED_OBSERVATION",
                    "source_kind": "NARRATIVE_OBSERVABLE",
                    "authorization_reason": auth_reason,
                }
            )
        else:
            rec_info = {
                "source_ref": src_ref,
                "observable_type": ob_type,
                "value": ob_val,
                "role": ob_role or None,
                "tags": sorted(ob_tags),
                "char_span": span_info.get("span"),
                "span_verified": bool(span_info.get("span_verified")),
                "category": drop_category,
                "reason": drop_reason or "NO_AUTHORIZED_FIELD_MAPPING",
                "authorization_decision": "NON_AUTHORIZED",
                "source_kind": "NARRATIVE_OBSERVABLE",
                "normalization_decision": "REJECTED_NOT_PROMOTED",
            }
            observable_decisions.append(
                {
                    "source_ref": src_ref,
                    "observable_type": ob_type,
                    "value": ob_val,
                    "role": ob_role or None,
                    "tags": sorted(ob_tags),
                    "char_span": span_info.get("span"),
                    "span_verified": bool(span_info.get("span_verified")),
                    "authorization_decision": "NON_AUTHORIZED",
                    "authorization_reason": drop_reason or "NO_AUTHORIZED_FIELD_MAPPING",
                    "source_kind": "NARRATIVE_OBSERVABLE",
                    "normalization_decision": "REJECTED_NOT_PROMOTED",
                }
            )
            if drop_category != "ALREADY_COVERED":
                non_authorized_observables.append(rec_info)
            dropped_observables.append(rec_info)

    platform, logsource_cat = _infer_logsource_and_platform(
        fields=merged_fields,
        explicit_platform=explicit_platform,
        explicit_logsource=explicit_logsource,
    )
    platform_grounding = (
        "EXPLICIT"
        if explicit_platform
        else (
            "UNKNOWN"
            if platform == "unknown"
            else (
                "INFERRED_FROM_STRUCTURED_TELEMETRY"
                if parsed_fields
                else "INFERRED_FROM_NARRATIVE_EXTENSION_UNCONFIRMED"
            )
        )
    )
    logsource_grounding = (
        "EXPLICIT"
        if explicit_logsource
        else (
            "UNKNOWN"
            if logsource_cat == "unknown"
            else (
                "INFERRED_FROM_STRUCTURED_TELEMETRY"
                if parsed_fields
                else "INFERRED_FROM_NARRATIVE_OBSERVABLE"
            )
        )
    )

    for rec in obs_records:
        rec.setdefault("logsource_category", logsource_cat)

    # Preserve FLAT / GRAPH_DISCOVERED / DUAL origin provenance without defaulting missing provenance to FLAT
    f_meta = getattr(bundle, "fusion_metadata", {}) or {}
    sel_by_orig = f_meta.get("selected_evidence_ids_by_origin") or {}
    flat_ids = set(sel_by_orig.get("FLAT") or []) | set(sel_by_orig.get("FLAT_ONLY") or [])
    graph_ids = set(sel_by_orig.get("GRAPH_DISCOVERED") or []) | set(sel_by_orig.get("KG_ONLY") or [])
    dual_ids = set(sel_by_orig.get("DUAL") or []) | set(sel_by_orig.get("DUAL_ORIGIN") or [])

    reference_records: List[Dict[str, Any]] = []
    for idx, ev in enumerate(list(getattr(bundle, "supporting_evidence", None) or []), 1):
        ev_d = ev.model_dump() if hasattr(ev, "model_dump") else (dict(ev) if isinstance(ev, dict) else {})
        eid = str(ev_d.get("evidence_id") or ev_d.get("node_id") or f"REF-{idx}")
        if eid in dual_ids:
            origin = "BOTH"
            retrieval_origin = "DUAL"
        elif eid in graph_ids:
            origin = "GRAPH"
            retrieval_origin = "GRAPH_DISCOVERED"
        elif eid in flat_ids:
            origin = "FLAT"
            retrieval_origin = "FLAT"
        else:
            raw_orig = str(ev_d.get("retrieval_origin") or ev_d.get("origin") or ev_d.get("candidate_origin") or "").strip().upper()
            if raw_orig in ("DUAL", "BOTH", "DUAL_ORIGIN"):
                origin, retrieval_origin = "BOTH", "DUAL"
            elif raw_orig in ("GRAPH", "GRAPH_DISCOVERED", "KG_ONLY"):
                origin, retrieval_origin = "GRAPH", "GRAPH_DISCOVERED"
            elif raw_orig in ("FLAT", "FLAT_ONLY"):
                origin, retrieval_origin = "FLAT", "FLAT"
            else:
                origin, retrieval_origin = "UNKNOWN", "UNKNOWN"
        canonical_txt = str(
            ev_d.get("summary")
            or ev_d.get("context")
            or ev_d.get("content")
            or ev_d.get("excerpt")
            or ev_d.get("title")
            or ""
        )
        reference_records.append(
            {
                "evidence_id": eid,
                "record_kind": str(ev_d.get("source_type") or ev_d.get("record_kind") or "cti_reference"),
                "canonical_text": canonical_txt,
                "origin": origin,
                "retrieval_origin": retrieval_origin,
            }
        )

    graph_triples = list(f_meta.get("graph_context_selected_triples") or [])
    # Strip pure metadata header lines (Platform/Logsource) from behavioral description
    # so extract_behavioral_requirements_v2 does not treat them as unmatched incident clauses.
    clean_desc_lines = [
        ln for ln in raw_content.splitlines()
        if not re.match(r"^\s*(platform|logsource|logsource_category|category)\s*[:=]", ln, re.IGNORECASE)
    ]
    clean_description = "\n".join(clean_desc_lines).strip() or raw_content
    ticket_dict = {
        "case_id": getattr(ticket, "ticket_id", ""),
        "title": getattr(ticket, "title", ""),
        "description": clean_description,
        "platform": platform,
        "logsource_category": logsource_cat,
    }
    return {
        "ticket_dict": ticket_dict,
        "observed_records": obs_records,
        "reference_records": reference_records,
        "graph_provenance": {
            "kg_triples_count": len(graph_triples),
            "kg_selected_triples": graph_triples,
            "selected_evidence_ids_by_origin": sel_by_orig,
        },
        "field_level_trace": {
            "parsed_raw_telemetry_fields": parsed_fields,
            "st1_observables_count": len(raw_obs),
            "observable_source": obs_resolution["observable_source"],
            "merged_observed_fields": merged_fields,
            "grounded_platform": platform,
            "platform_grounding": platform_grounding,
            "grounded_logsource_category": logsource_cat,
            "logsource_grounding": logsource_grounding,
            "observation_alias_to_source": obs_alias_to_source,
        },
        "adapter_diagnostics": {
            "observable_source": obs_resolution["observable_source"],
            "collection_present": obs_resolution["collection_present"],
            "collection_empty": obs_resolution["collection_empty"],
            "collection_conflict": obs_resolution["collection_conflict"],
            "direct_collection_count": obs_resolution["direct_count"],
            "nested_collection_count": obs_resolution["nested_count"],
            "st1_extracted_count": len(raw_obs),
            "observables_received_count": len(raw_obs),
            "structured_telemetry_fields": dict(parsed_fields),
            "authorized_observed_count": len(obs_records),
            "rejected_or_ambiguous_count": len(non_authorized_observables),
            "platform_grounding": platform_grounding,
            "logsource_grounding": logsource_grounding,
            "observable_decisions": observable_decisions,
            "retained_observables": retained_observables,
            "non_authorized_observables": non_authorized_observables,
            "dropped_observables": dropped_observables,
            "field_conflicts": field_conflicts,
        },
    }
