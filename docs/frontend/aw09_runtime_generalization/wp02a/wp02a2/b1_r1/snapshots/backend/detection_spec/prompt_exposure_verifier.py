"""Strict Prompt Exposure & Paired Treatment Diff Verifier (AW09-WP02A.2-B1).

Implements B0-F04 and B0-F07 verification contracts:
- Strict <UNTRUSTED_SECURITY_DATA> extraction rejecting missing, ambiguous, duplicate-tag,
  duplicate-JSON-key, conflicting-evidence-ID, or schema-invalid payloads.
- Exact evidence body & graph-triple verification against trusted context records
  without minimum 4-character body length heuristics (preserving short legitimate observables).
- Separation of Unicode characters, UTF-8 bytes, heuristic token estimates, and vendor usage.
- Offline outbound envelope verification for Gemini and OpenAI request payloads.
- Paired-arm prompt comparison distinguishing metadata-only deltas from substantive content diffs.
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from backend.detection_spec.context_models import DetectionGenerationContext


_OPEN_TAG_RE = re.compile(r"<\s*untrusted_security_data\s*>", re.IGNORECASE)
_CLOSE_TAG_RE = re.compile(r"</\s*untrusted_security_data\s*>", re.IGNORECASE)

# Keys forbidden in prompt-facing projection (B0-F04)
FORBIDDEN_PROMPT_TELEMETRY_KEYS: Set[str] = {
    "generation_architecture",
    "kg_mode",
    "kg_contributed_to_fusion",
    "kg_candidate_count",
    "kg_path_count",
    "candidate_origin",
    "final_score",
    "graph_relevance_score",
    "graph_hops",
    "context_truncation_diagnostics",
    "evidence_bundle_summary",
    "context_provenance",
    "assembled_at",
    "bundle_generated_at",
    "generation_run_id",
    "excluded_candidates",
    "excluded_evidence_items",
    "excluded_graph_items",
}


class PromptExposureParseError(ValueError):
    """Structured error raised when <UNTRUSTED_SECURITY_DATA> extraction or validation fails."""

    def __init__(self, error_code: str, message: str) -> None:
        self.error_code = error_code
        super().__init__(message)


def _strict_no_duplicate_keys_hook(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    """Reject JSON objects containing duplicate keys at any nesting depth."""
    obj: Dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise PromptExposureParseError("DUPLICATE_JSON_KEY", f"Duplicate JSON key '{k}' detected in prompt block.")
        obj[k] = v
    return obj


def _unescape_delimiter_literals(text: Optional[str]) -> Optional[str]:
    if text is None:
        return None
    out = text.replace("&lt;/UNTRUSTED_SECURITY_DATA&gt;", "</UNTRUSTED_SECURITY_DATA>")
    out = out.replace("&lt;UNTRUSTED_SECURITY_DATA&gt;", "<UNTRUSTED_SECURITY_DATA>")
    return out


def _normalize_body_field(val: Any) -> str:
    if val is None:
        return ""
    return _unescape_delimiter_literals(str(val)) or ""


def extract_untrusted_security_data_block(user_prompt: str) -> Dict[str, Any]:
    """Strictly extract and validate JSON inside <UNTRUSTED_SECURITY_DATA>...</UNTRUSTED_SECURITY_DATA>.

    Returns parsed dict alongside exact delimiter/byte/char metrics, or raises PromptExposureParseError.
    """
    if not isinstance(user_prompt, str) or not user_prompt:
        raise PromptExposureParseError("EMPTY_USER_PROMPT", "User prompt is empty or non-string.")

    open_matches = list(_OPEN_TAG_RE.finditer(user_prompt))
    close_matches = list(_CLOSE_TAG_RE.finditer(user_prompt))

    if len(open_matches) != 1 or len(close_matches) != 1:
        raise PromptExposureParseError(
            "UNTRUSTED_BLOCK_MISSING_OR_AMBIGUOUS",
            f"Expected exactly 1 <UNTRUSTED_SECURITY_DATA> pair, found open={len(open_matches)} close={len(close_matches)}.",
        )

    open_m = open_matches[0]
    close_m = close_matches[0]
    if open_m.end() >= close_m.start():
        raise PromptExposureParseError(
            "UNTRUSTED_BLOCK_INVALID_ORDER",
            "Closing </UNTRUSTED_SECURITY_DATA> appears before opening tag.",
        )

    block_raw = user_prompt[open_m.end() : close_m.start()].strip()
    if not block_raw:
        raise PromptExposureParseError("UNTRUSTED_BLOCK_EMPTY", "Untrusted security data block is empty.")

    try:
        parsed = json.loads(block_raw, object_pairs_hook=_strict_no_duplicate_keys_hook)
    except PromptExposureParseError:
        raise
    except Exception as exc:
        raise PromptExposureParseError("MALFORMED_UNTRUSTED_JSON", f"Invalid JSON inside prompt block: {exc}") from exc

    if not isinstance(parsed, dict):
        raise PromptExposureParseError("INVALID_UNTRUSTED_SCHEMA", "Top-level prompt block JSON must be an object.")

    ev_items = parsed.get("evidence_items")
    if not isinstance(ev_items, list):
        raise PromptExposureParseError("INVALID_EVIDENCE_ITEMS_SCHEMA", "'evidence_items' must be a JSON array.")

    seen_eids: Set[str] = set()
    for idx, item in enumerate(ev_items):
        if not isinstance(item, dict):
            raise PromptExposureParseError(
                "INVALID_EVIDENCE_ITEM_TYPE", f"evidence_items[{idx}] must be an object."
            )
        eid = item.get("evidence_id")
        if not isinstance(eid, str) or not eid.strip():
            raise PromptExposureParseError(
                "MISSING_EVIDENCE_ID", f"evidence_items[{idx}] missing valid non-empty evidence_id."
            )
        if eid in seen_eids:
            raise PromptExposureParseError(
                "CONFLICTING_DUPLICATE_EVIDENCE_ID",
                f"Duplicate evidence_id '{eid}' inside prompt evidence_items.",
            )
        seen_eids.add(eid)

    g_items = parsed.get("graph_context", [])
    if not isinstance(g_items, list):
        raise PromptExposureParseError("INVALID_GRAPH_CONTEXT_SCHEMA", "'graph_context' must be a JSON array.")
    seen_triple_tuples: Set[Tuple[str, str, str, int, str]] = set()
    seen_edge_meta: Dict[Tuple[str, str, str], Tuple[int, str]] = {}
    for idx, g_it in enumerate(g_items):
        if not isinstance(g_it, dict):
            raise PromptExposureParseError(
                "INVALID_GRAPH_ITEM_TYPE", f"graph_context[{idx}] must be an object."
            )
        for req_k in ("source_node_id", "relation_type", "target_node_id"):
            val = g_it.get(req_k)
            if not isinstance(val, str) or not val.strip():
                raise PromptExposureParseError(
                    "INVALID_GRAPH_ITEM_FIELD", f"graph_context[{idx}] missing '{req_k}'."
                )
        hop_v = g_it.get("hop", 1)
        if not isinstance(hop_v, int) or isinstance(hop_v, bool) or hop_v < 1:
            raise PromptExposureParseError(
                "INVALID_GRAPH_ITEM_HOP", f"graph_context[{idx}] has invalid hop={hop_v!r}."
            )
        edge_key = (
            g_it["source_node_id"].strip(),
            g_it["relation_type"].strip(),
            g_it["target_node_id"].strip(),
        )
        tier_s = str(g_it.get("confidence_tier", "")).strip()
        full_tup = (edge_key[0], edge_key[1], edge_key[2], hop_v, tier_s)
        if full_tup in seen_triple_tuples:
            raise PromptExposureParseError(
                "DUPLICATE_GRAPH_TRIPLE",
                f"Duplicate graph_context triple {edge_key!r} at index {idx}.",
            )
        if edge_key in seen_edge_meta and seen_edge_meta[edge_key] != (hop_v, tier_s):
            raise PromptExposureParseError(
                "CONFLICTING_DUPLICATE_GRAPH_TRIPLE",
                f"Conflicting metadata for duplicate graph_context edge {edge_key!r} at index {idx}.",
            )
        seen_triple_tuples.add(full_tup)
        seen_edge_meta[edge_key] = (hop_v, tier_s)

    if not isinstance(parsed.get("ticket"), dict) or not isinstance(parsed.get("detection_context"), dict):
        raise PromptExposureParseError(
            "INVALID_UNTRUSTED_SCHEMA", "Prompt block must contain valid 'ticket' and 'detection_context' objects."
        )

    return {
        "parsed": parsed,
        "block_unicode_chars": len(block_raw),
        "block_utf8_bytes": len(block_raw.encode("utf-8")),
    }


def _scan_forbidden_prompt_keys(obj: Any, path: str = "") -> List[str]:
    hits: List[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            cur = f"{path}.{k}" if path else str(k)
            if k in FORBIDDEN_PROMPT_TELEMETRY_KEYS:
                hits.append(cur)
            hits.extend(_scan_forbidden_prompt_keys(v, cur))
    elif isinstance(obj, list):
        for idx, it in enumerate(obj):
            hits.extend(_scan_forbidden_prompt_keys(it, f"{path}[{idx}]"))
    return hits


def verify_serialized_prompt_exposure(
    *,
    system_prompt: str,
    user_prompt: str,
    trusted_context: Optional[DetectionGenerationContext] = None,
    origin_by_evidence_id: Optional[Mapping[str, str]] = None,
    require_no_forbidden_telemetry_keys: bool = True,
    expected_invocation_id: Optional[str] = None,
    observed_invocation_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Verify exact evidence IDs, bodies, triples, and prompt purity against serialized user_prompt."""
    sys_chars = len(system_prompt or "")
    sys_bytes = len((system_prompt or "").encode("utf-8"))
    usr_chars = len(user_prompt or "")
    usr_bytes = len((user_prompt or "").encode("utf-8"))
    est_tokens_char_div_4 = max(1, ((sys_chars + usr_chars) + 3) // 4) if (sys_chars + usr_chars) > 0 else 0

    try:
        extracted = extract_untrusted_security_data_block(user_prompt)
    except PromptExposureParseError as perr:
        return {
            "verification_status": "FAILED_INVALID_PROMPT_BLOCK",
            "error_code": perr.error_code,
            "error_message": str(perr),
            "system_prompt_char_count": sys_chars,
            "system_prompt_utf8_byte_count": sys_bytes,
            "user_prompt_char_count": usr_chars,
            "user_prompt_utf8_byte_count": usr_bytes,
            "estimated_tokens_char_div_4": est_tokens_char_div_4,
            "prompt_serialized_evidence_ids": [],
            "prompt_evidence_body_verified_ids": [],
            "prompt_serialized_triples": [],
            "kg_triples_injected_count": None,
            "kg_prompt_injection_status": "PROMPT_PARSE_FAILED",
            "prompt_verification_method": "STRUCTURED_UNTRUSTED_BLOCK_JSON_PARSE",
        }

    parsed = extracted["parsed"]
    forbidden_hits = _scan_forbidden_prompt_keys(parsed) if require_no_forbidden_telemetry_keys else []
    if forbidden_hits:
        return {
            "verification_status": "FAILED_PROMPT_CONTAMINATION",
            "error_code": "FORBIDDEN_TELEMETRY_IN_PROMPT",
            "error_message": f"Prompt JSON contains non-prompt telemetry/arm keys: {forbidden_hits}",
            "forbidden_telemetry_keys": forbidden_hits,
            "system_prompt_char_count": sys_chars,
            "system_prompt_utf8_byte_count": sys_bytes,
            "user_prompt_char_count": usr_chars,
            "user_prompt_utf8_byte_count": usr_bytes,
            "estimated_tokens_char_div_4": est_tokens_char_div_4,
            "prompt_serialized_evidence_ids": [],
            "prompt_evidence_body_verified_ids": [],
            "prompt_serialized_triples": [],
            "kg_triples_injected_count": None,
            "kg_prompt_injection_status": "PROMPT_CONTAMINATION_DETECTED",
            "prompt_verification_method": "STRUCTURED_UNTRUSTED_BLOCK_JSON_PARSE",
        }

    if trusted_context is None:
        return {
            "verification_status": "FAILED_MISSING_TRUSTED_CONTEXT",
            "error_code": "MISSING_TRUSTED_CONTEXT",
            "error_message": "Trusted DetectionGenerationContext is required to verify prompt exposure (fail closed).",
            "system_prompt_char_count": sys_chars,
            "system_prompt_utf8_byte_count": sys_bytes,
            "user_prompt_char_count": usr_chars,
            "user_prompt_utf8_byte_count": usr_bytes,
            "context_block_unicode_chars": extracted["block_unicode_chars"],
            "context_block_utf8_bytes": extracted["block_utf8_bytes"],
            "estimated_tokens_char_div_4": est_tokens_char_div_4,
            "prompt_serialized_evidence_ids": [],
            "prompt_evidence_body_verified_ids": [],
            "prompt_serialized_triples": [],
            "kg_triples_injected_count": None,
            "kg_prompt_injection_status": "MISSING_TRUSTED_CONTEXT",
            "prompt_verification_method": "STRUCTURED_UNTRUSTED_BLOCK_JSON_PARSE",
        }

    if expected_invocation_id is not None and (
        not isinstance(observed_invocation_id, str)
        or not observed_invocation_id.strip()
        or observed_invocation_id != expected_invocation_id
    ):
        return {
            "verification_status": "FAILED_INVOCATION_MISMATCH",
            "error_code": "INVOCATION_CORRELATION_MISMATCH",
            "error_message": (
                f"Observed invocation_id {observed_invocation_id!r} does not match expected {expected_invocation_id!r}."
            ),
            "system_prompt_char_count": sys_chars,
            "system_prompt_utf8_byte_count": sys_bytes,
            "user_prompt_char_count": usr_chars,
            "user_prompt_utf8_byte_count": usr_bytes,
            "context_block_unicode_chars": extracted["block_unicode_chars"],
            "context_block_utf8_bytes": extracted["block_utf8_bytes"],
            "estimated_tokens_char_div_4": est_tokens_char_div_4,
            "prompt_serialized_evidence_ids": [],
            "prompt_evidence_body_verified_ids": [],
            "prompt_serialized_triples": [],
            "kg_triples_injected_count": None,
            "kg_prompt_injection_status": "INVOCATION_CORRELATION_MISMATCH",
            "prompt_verification_method": "STRUCTURED_UNTRUSTED_BLOCK_JSON_PARSE",
        }

    trusted_ev_map: Dict[str, Any] = {}
    trusted_triple_set: Set[Tuple[str, str, str, int, str]] = set()
    for t_ev in trusted_context.evidence_items:
        trusted_ev_map[t_ev.evidence_id] = t_ev
    for t_g in getattr(trusted_context, "graph_context", []) or []:
        trusted_triple_set.add(
            (t_g.source_node_id, t_g.relation_type, t_g.target_node_id, t_g.hop, t_g.confidence_tier)
        )

    serialized_ids: List[str] = []
    verified_body_ids: List[str] = []
    mismatched_body_ids: List[str] = []
    empty_body_ids: List[str] = []
    unexpected_ids: List[str] = []

    for item in parsed["evidence_items"]:
        eid = item["evidence_id"]
        serialized_ids.append(eid)

        p_raw = _normalize_body_field(item.get("raw_value"))
        p_norm = _normalize_body_field(item.get("normalized_value"))
        p_ctx = _normalize_body_field(item.get("context"))
        has_substantive_body = bool(p_raw.strip() or p_norm.strip() or p_ctx.strip())

        t_ev = trusted_ev_map.get(eid)
        if t_ev is None:
            unexpected_ids.append(eid)
            continue
        t_raw = _normalize_body_field(getattr(t_ev, "raw_value", None))
        t_norm = _normalize_body_field(getattr(t_ev, "normalized_value", None))
        t_ctx = _normalize_body_field(getattr(t_ev, "context", None))
        exact_body_match = (p_raw == t_raw) and (p_norm == t_norm) and (p_ctx == t_ctx)
        if not exact_body_match:
            mismatched_body_ids.append(eid)
        elif not has_substantive_body:
            empty_body_ids.append(eid)
        else:
            verified_body_ids.append(eid)

    missing_from_prompt_ids = sorted(set(trusted_ev_map.keys()) - set(serialized_ids))

    serialized_triples: List[Dict[str, Any]] = []
    parsed_triple_set: Set[Tuple[str, str, str, int, str]] = set()
    for g_it in parsed.get("graph_context", []):
        tup = (
            g_it["source_node_id"],
            g_it["relation_type"],
            g_it["target_node_id"],
            int(g_it.get("hop", 1)),
            str(g_it.get("confidence_tier", "")),
        )
        parsed_triple_set.add(tup)
        serialized_triples.append({
            "source_node_id": tup[0],
            "relation_type": tup[1],
            "target_node_id": tup[2],
            "hop": tup[3],
            "confidence_tier": tup[4],
        })

    context_triple_mismatch = parsed_triple_set != trusted_triple_set

    origin_counts = {"FLAT_ONLY": 0, "KG_ONLY": 0, "DUAL_ORIGIN": 0, "UNKNOWN_ORIGIN": 0}
    serialized_ids_by_origin: Dict[str, List[str]] = {
        "FLAT_ONLY": [],
        "KG_ONLY": [],
        "DUAL_ORIGIN": [],
        "UNKNOWN_ORIGIN": [],
    }
    for eid in serialized_ids:
        raw_orig = (origin_by_evidence_id or {}).get(eid)
        if not raw_orig and eid in trusted_ev_map:
            raw_orig = getattr(trusted_ev_map[eid], "candidate_origin", None)
        norm_orig = _map_canonical_origin(raw_orig)
        origin_counts[norm_orig] += 1
        serialized_ids_by_origin[norm_orig].append(eid)

    reconciled_ok = (
        not unexpected_ids
        and not missing_from_prompt_ids
        and not mismatched_body_ids
        and not empty_body_ids
        and not context_triple_mismatch
    )

    triple_count = len(serialized_triples)
    return {
        "verification_status": "VERIFIED" if reconciled_ok else "FAILED_CONTEXT_MISMATCH",
        "error_code": None if reconciled_ok else "PROMPT_CONTEXT_RECONCILIATION_MISMATCH",
        "prompt_verification_method": "STRUCTURED_UNTRUSTED_BLOCK_JSON_PARSE",
        "system_prompt_char_count": sys_chars,
        "system_prompt_utf8_byte_count": sys_bytes,
        "user_prompt_char_count": usr_chars,
        "user_prompt_utf8_byte_count": usr_bytes,
        "context_block_unicode_chars": extracted["block_unicode_chars"],
        "context_block_utf8_bytes": extracted["block_utf8_bytes"],
        "estimated_tokens_char_div_4": est_tokens_char_div_4,
        "prompt_serialized_evidence_ids": serialized_ids,
        "prompt_evidence_body_verified_ids": verified_body_ids,
        "prompt_empty_body_ids": empty_body_ids,
        "prompt_mismatched_body_ids": mismatched_body_ids,
        "prompt_unexpected_evidence_ids": unexpected_ids,
        "prompt_missing_evidence_ids": missing_from_prompt_ids,
        "serialized_ids_by_origin": serialized_ids_by_origin,
        "serialized_origin_counts": origin_counts,
        "prompt_serialized_triples": serialized_triples,
        "kg_triples_injected_count": triple_count,
        "kg_prompt_injection_status": f"KG_TRIPLES_INJECTED = {triple_count}",
        "parsed_context_projection": parsed,
    }


def _map_canonical_origin(raw_origin: Any) -> str:
    if raw_origin is None:
        return "UNKNOWN_ORIGIN"
    val = raw_origin.value if hasattr(raw_origin, "value") else str(raw_origin)
    upper = val.strip().upper()
    if upper in ("FLAT", "FLAT_ONLY"):
        return "FLAT_ONLY"
    if upper in ("GRAPH_DISCOVERED", "KG_ONLY"):
        return "KG_ONLY"
    if upper in ("DUAL", "DUAL_ORIGIN"):
        return "DUAL_ORIGIN"
    return "UNKNOWN_ORIGIN"


def verify_provider_outbound_envelope(
    *,
    provider_vendor: str,
    envelope: Mapping[str, Any],
    expected_system_prompt: str,
    expected_user_prompt: str,
    expected_model: Optional[str] = None,
    trusted_context: Optional[DetectionGenerationContext] = None,
) -> Dict[str, Any]:
    """Verify offline mocked Gemini/OpenAI outbound envelope matches serialized prompt & schema."""
    vendor = (provider_vendor or "").strip().lower()
    if vendor == "gemini":
        sys_parts = ((envelope.get("system_instruction") or {}).get("parts")) or []
        sys_text = sys_parts[0].get("text") if sys_parts and isinstance(sys_parts[0], dict) else ""
        contents = envelope.get("contents") or []
        usr_parts = contents[0].get("parts") if contents and isinstance(contents[0], dict) else []
        usr_text = usr_parts[0].get("text") if usr_parts and isinstance(usr_parts[0], dict) else ""
        model_match = True  # Gemini carries model in request URL
    elif vendor == "openai":
        sys_text = envelope.get("instructions") or ""
        usr_text = envelope.get("input") or ""
        model_match = (expected_model is None) or (envelope.get("model") == expected_model)
    else:
        raise ValueError(f"Unsupported provider_vendor for envelope verification: {provider_vendor!r}")

    prompt_check = verify_serialized_prompt_exposure(
        system_prompt=sys_text,
        user_prompt=usr_text,
        trusted_context=trusted_context,
    )
    sys_exact = sys_text == expected_system_prompt
    usr_exact = usr_text == expected_user_prompt
    verified = sys_exact and usr_exact and model_match and (prompt_check["verification_status"] == "VERIFIED")
    return {
        "envelope_verified": verified,
        "provider_vendor": vendor,
        "system_prompt_exact_match": sys_exact,
        "user_prompt_exact_match": usr_exact,
        "model_exact_match": model_match,
        "prompt_exposure_check": prompt_check,
    }


def compare_paired_prompt_payloads(
    *,
    flat_system_prompt: str,
    flat_user_prompt: str,
    kg_system_prompt: str,
    kg_user_prompt: str,
    flat_request_settings: Optional[Mapping[str, Any]] = None,
    kg_request_settings: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    """Compare paired FLAT vs KG prompts rigorously across all substantive dimensions (B0-F04)."""
    flat_parsed = extract_untrusted_security_data_block(flat_user_prompt)["parsed"]
    kg_parsed = extract_untrusted_security_data_block(kg_user_prompt)["parsed"]

    flat_eids = [e["evidence_id"] for e in flat_parsed["evidence_items"]]
    kg_eids = [e["evidence_id"] for e in kg_parsed["evidence_items"]]
    flat_ev_by_id = {e["evidence_id"]: e for e in flat_parsed["evidence_items"]}
    kg_ev_by_id = {e["evidence_id"]: e for e in kg_parsed["evidence_items"]}

    added_eids = [eid for eid in kg_eids if eid not in flat_ev_by_id]
    removed_eids = [eid for eid in flat_eids if eid not in kg_ev_by_id]
    common_in_flat = [eid for eid in flat_eids if eid in kg_ev_by_id]
    common_in_kg = [eid for eid in kg_eids if eid in flat_ev_by_id]
    evidence_ordering_changed = (flat_eids != kg_eids) or (common_in_flat != common_in_kg)

    evidence_body_diffs: List[str] = []
    for eid in common_in_flat:
        if flat_ev_by_id[eid] != kg_ev_by_id[eid]:
            evidence_body_diffs.append(eid)

    def _triple_tuple(g: Mapping[str, Any]) -> Tuple[str, str, str, int, str]:
        return (
            str(g["source_node_id"]),
            str(g["relation_type"]),
            str(g["target_node_id"]),
            int(g.get("hop", 1)),
            str(g.get("confidence_tier", "")),
        )

    flat_triples = [_triple_tuple(g) for g in flat_parsed.get("graph_context", [])]
    kg_triples = [_triple_tuple(g) for g in kg_parsed.get("graph_context", [])]
    added_triples = [t for t in kg_triples if t not in set(flat_triples)]
    removed_triples = [t for t in flat_triples if t not in set(kg_triples)]

    system_prompt_changed = flat_system_prompt != kg_system_prompt
    ticket_changed = flat_parsed.get("ticket") != kg_parsed.get("ticket")
    grounded_attacks_changed = flat_parsed.get("grounded_attacks") != kg_parsed.get("grounded_attacks")
    grounded_entities_changed = flat_parsed.get("grounded_entities") != kg_parsed.get("grounded_entities")
    detection_context_changed = flat_parsed.get("detection_context") != kg_parsed.get("detection_context")
    constraints_changed = flat_parsed.get("generation_constraints") != kg_parsed.get("generation_constraints")
    request_settings_changed = (dict(flat_request_settings or {}) != dict(kg_request_settings or {}))

    exact_user_prompt_equal = flat_user_prompt == kg_user_prompt
    exact_system_prompt_equal = not system_prompt_changed

    has_new_evidence_exposure = bool(added_eids or removed_eids or evidence_body_diffs)
    has_relational_exposure = bool(added_triples or removed_triples)
    has_ranking_contribution_only = (
        evidence_ordering_changed and not has_new_evidence_exposure and not has_relational_exposure
    )
    has_substantive_content_change = bool(
        system_prompt_changed
        or ticket_changed
        or has_new_evidence_exposure
        or evidence_ordering_changed
        or has_relational_exposure
        or grounded_attacks_changed
        or grounded_entities_changed
        or detection_context_changed
        or constraints_changed
    )

    return {
        "exact_system_prompt_equal": exact_system_prompt_equal,
        "exact_user_prompt_equal": exact_user_prompt_equal,
        "system_prompt_changed": system_prompt_changed,
        "ticket_changed": ticket_changed,
        "added_evidence_ids": added_eids,
        "removed_evidence_ids": removed_eids,
        "evidence_body_diffs": evidence_body_diffs,
        "evidence_ordering_changed": evidence_ordering_changed,
        "added_graph_triples": added_triples,
        "removed_graph_triples": removed_triples,
        "grounded_attacks_changed": grounded_attacks_changed,
        "grounded_entities_changed": grounded_entities_changed,
        "detection_context_changed": detection_context_changed,
        "constraints_changed": constraints_changed,
        "request_settings_changed": request_settings_changed,
        "has_new_evidence_exposure": has_new_evidence_exposure,
        "has_relational_exposure": has_relational_exposure,
        "has_ranking_contribution_only": has_ranking_contribution_only,
        "has_substantive_content_change": has_substantive_content_change,
    }
