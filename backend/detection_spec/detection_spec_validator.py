"""Post-Generation Grounding Validator for Detection Specifications (Phase LLM-1.1)."""

import re
from typing import Any, Dict, List, Optional, Set, Tuple

from backend.detection_spec.context_models import DetectionGenerationContext
from backend.detection_spec.detection_spec_models import (
    ATTACK_ID_PATTERN,
    DetectionSpecification,
    SelectionOperator,
    ValidationStatus,
)


FORBIDDEN_EVALUATION_KEYS: Set[str] = {
    "target_evidence_ids",
    "expected_attack_ids",
    "expected_target_entities",
    "expected_analytics",
    "expected_log_sources",
    "ground_truth_label",
    "evaluation_label_store",
    "evaluation_store",
    "benchmark_labels",
}

IDENTIFIER_PATTERN: re.Pattern = re.compile(r"^[a-zA-Z0-9_]+$")


def _has_actionable_indicator_evidence(
    target_val: str,
    cited_eids: List[str],
    evidence_map: Dict[str, Any],
) -> bool:
    """Verify cited evidence exists, matches the value, and is an actionable indicator observation (evidence_type == 'indicator')."""
    val_norm = target_val.lower().strip()
    for eid in cited_eids:
        ev = evidence_map.get(eid)
        if ev is None:
            continue
        ev_type_raw = getattr(ev, "evidence_type", None)
        if ev_type_raw is None and isinstance(ev, dict):
            ev_type_raw = ev.get("evidence_type")
        ev_type = str(getattr(ev_type_raw, "value", ev_type_raw) or "").lower().strip()
        if ev_type.startswith("evidencetype."):
            ev_type = ev_type.split(".", 1)[1]
        if ev_type != "indicator":
            continue
        ev_norm = (getattr(ev, "normalized_value", None) or "").lower().strip()
        ev_raw = (getattr(ev, "raw_value", None) or "").lower().strip()
        if ev_norm == val_norm or ev_raw == val_norm:
            return True
    return False


def _validate_operator_value_semantics(
    operator: SelectionOperator,
    value: Any,
    criterion_id: str,
) -> Optional[str]:
    """Validate operator and value compatibility. Returns error message if invalid, None if valid."""
    op = operator if isinstance(operator, SelectionOperator) else SelectionOperator(operator)

    if op == SelectionOperator.EQUALS:
        if isinstance(value, list):
            return f"Criterion '{criterion_id}' with operator 'equals' requires a scalar value, got list: {value}."
        if not isinstance(value, (str, int, float, bool)):
            return f"Criterion '{criterion_id}' with operator 'equals' requires a scalar value (str, int, float, bool), got {type(value).__name__}."
        if isinstance(value, str) and any(c in value for c in ("*", "?")):
            return f"Criterion '{criterion_id}' with operator 'equals' contains wildcard syntax ('*' or '?') in value '{value}'. Use a regex or pattern operator instead."

    elif op in (SelectionOperator.CONTAINS, SelectionOperator.STARTSWITH, SelectionOperator.ENDSWITH):
        if not isinstance(value, str):
            return f"Criterion '{criterion_id}' with operator '{op.value}' requires a string value, got {type(value).__name__}."
        if any(c in value for c in ("*", "?")):
            return f"Criterion '{criterion_id}' with operator '{op.value}' contains redundant wildcard characters in value '{value}'."

    elif op == SelectionOperator.IN:
        if not isinstance(value, list):
            return f"Criterion '{criterion_id}' with operator 'in' requires a list value, got {type(value).__name__}."
        if len(value) == 0:
            return f"Criterion '{criterion_id}' with operator 'in' requires a non-empty list."
        if not all(isinstance(x, (str, int, float, bool)) for x in value):
            return f"Criterion '{criterion_id}' with operator 'in' must contain only scalar items."

    elif op == SelectionOperator.REGEX:
        if not isinstance(value, str):
            return f"Criterion '{criterion_id}' with operator 'regex' requires a string pattern, got {type(value).__name__}."
        try:
            re.compile(value)
        except re.error as err:
            return f"Criterion '{criterion_id}' with operator 'regex' contains invalid regex pattern '{value}': {err}."

    elif op == SelectionOperator.EXISTS:
        return (
            f"Criterion '{criterion_id}' uses unsupported operator 'exists'. "
            f"Supported operators: ['equals', 'contains', 'startswith', 'endswith', 'regex', 'in']."
        )

    return None


def _detect_contradictory_conditions(
    spec: DetectionSpecification,
) -> Tuple[List[str], Set[str]]:
    """Detect logical contradictions across selection conditions, filters, and condition expression."""
    contradiction_msgs: List[str] = []
    contradicting_ids: Set[str] = set()
    cond_raw = (spec.condition or "").strip()
    cond_lower = cond_raw.lower()

    # 1. Self-contradictory boolean expression: <id> and not <id>
    for sel in spec.selection_conditions:
        sid = sel.selection_id
        pattern = rf"\b{re.escape(sid.lower())}\b\s+and\s+not\s+\b{re.escape(sid.lower())}\b"
        rev_pattern = rf"\bnot\s+{re.escape(sid.lower())}\b\s+and\s+\b{re.escape(sid.lower())}\b"
        if re.search(pattern, cond_lower) or re.search(rev_pattern, cond_lower):
            contradiction_msgs.append(
                f"Contradictory detection condition: expression '{cond_raw}' requires '{sid}' and 'not {sid}' simultaneously."
            )
            contradicting_ids.add(sid)

    # 2. Mutually exclusive scalar 'equals' predicates on the same field combined under 'and' (without 'or')
    if " and " in cond_lower and " or " not in cond_lower:
        equals_by_field: Dict[str, List[Tuple[str, str]]] = {}
        for sel in spec.selection_conditions:
            op_val = sel.operator.value if hasattr(sel.operator, "value") else str(sel.operator)
            if op_val == "equals" and not isinstance(sel.value, list):
                if re.search(rf"\b{re.escape(sel.selection_id.lower())}\b", cond_lower) and not re.search(
                    rf"\bnot\s+{re.escape(sel.selection_id.lower())}\b", cond_lower
                ):
                    f_key = sel.field.lower().strip()
                    v_norm = str(sel.value).lower().strip()
                    equals_by_field.setdefault(f_key, []).append((sel.selection_id, v_norm))

        for f_key, pairs in equals_by_field.items():
            distinct_vals = {v for _, v in pairs}
            if len(distinct_vals) > 1:
                ids_list = [sid for sid, _ in pairs]
                vals_list = [v for _, v in pairs]
                contradiction_msgs.append(
                    f"Contradictory detection conditions on field '{f_key}': selectors {ids_list} require mutually exclusive "
                    f"exact values {vals_list} simultaneously under AND conjunction."
                )
                contradicting_ids.update(ids_list)

    # Detect incompatible equals/prefix/suffix predicates under a
    # simple positive AND expression. Complex expressions are excluded.
    condition_tokens = cond_lower.split()
    declared_ids = {
        s.selection_id.lower()
        for s in spec.selection_conditions
    }

    simple_and = (
        len(condition_tokens) >= 3
        and all(
            token == "and" if i % 2 else token in declared_ids
            for i, token in enumerate(condition_tokens)
        )
        and len(condition_tokens) % 2 == 1
    )

    if simple_and:
        for exact in spec.selection_conditions:
            exact_op = (
                exact.operator.value
                if hasattr(exact.operator, "value")
                else str(exact.operator)
            )

            if exact_op != "equals" or not isinstance(exact.value, str):
                continue

            for other in spec.selection_conditions:
                if other.selection_id == exact.selection_id:
                    continue

                if exact.field.lower().strip() != other.field.lower().strip():
                    continue

                other_op = (
                    other.operator.value
                    if hasattr(other.operator, "value")
                    else str(other.operator)
                )

                if other_op not in ("startswith", "endswith"):
                    continue

                if not isinstance(other.value, str):
                    continue

                exact_value = exact.value.lower().strip()
                other_value = other.value.lower().strip()

                compatible = (
                    exact_value.startswith(other_value)
                    if other_op == "startswith"
                    else exact_value.endswith(other_value)
                )

                if not compatible:
                    contradiction_msgs.append(
                        f"Contradictory detection conditions on field "
                        f"'{exact.field}': selector '{exact.selection_id}' "
                        f"requires equals '{exact.value}', while "
                        f"'{other.selection_id}' requires {other_op} "
                        f"'{other.value}' under AND conjunction."
                    )
                    contradicting_ids.update(
                        (exact.selection_id, other.selection_id)
                    )

    # 3. Selection condition directly negated by an identical filter (P and not P)
    for sel in spec.selection_conditions:
        sel_op = sel.operator.value if hasattr(sel.operator, "value") else str(sel.operator)
        sel_val_norm = str(sel.value).lower().strip()
        for flt in spec.filters:
            flt_op = flt.operator.value if hasattr(flt.operator, "value") else str(flt.operator)
            flt_val_norm = str(flt.value).lower().strip()
            if (
                sel.field.lower().strip() == flt.field.lower().strip()
                and sel_op == flt_op
                and sel_val_norm == flt_val_norm
                and re.search(rf"\bnot\s+{re.escape(flt.filter_id.lower())}\b", cond_lower)
            ):
                contradiction_msgs.append(
                    f"Contradictory detection condition: selection '{sel.selection_id}' and negated filter "
                    f"'{flt.filter_id}' assert identical predicate ({sel.field} {sel_op} '{sel.value}')."
                )
                contradicting_ids.add(sel.selection_id)
                contradicting_ids.add(flt.filter_id)

    return contradiction_msgs, contradicting_ids


def _explicitly_negated_process_claim(
    field: str, value: Any, evidence_text: str
) -> bool:
    """Detect limited, explicit negations of process-related claims.

    This is not a general semantic entailment classifier.
    """
    if not isinstance(value, str):
        return False

    import ntpath

    field_norm = field.lower().strip()
    value_norm = value.lower().strip()
    text = evidence_text.lower()

    if field_norm in ("image", "processname"):
        executable = ntpath.basename(
            value_norm.replace("/", "\\")
        )
        stem = (
            executable[:-4]
            if executable.endswith(".exe")
            else executable
        )

        if len(stem) < 3:
            return False

        target = re.compile(
            r"(?<![a-z0-9_.-])"
            + re.escape(stem)
            + r"(?:\.exe)?(?![a-z0-9_.-])"
        )

    elif field_norm == "commandline" and value_norm in (
        "-enc",
        "-encodedcommand",
    ):
        target = re.compile(
            r"(?<![a-z0-9])"
            r"(?:-enc|-encodedcommand|encoded[\s-]*command)"
            r"(?![a-z0-9])"
        )

    else:
        return False

    sentences = re.split(r"(?<=[.!?])\s+", text)

    negative = False
    positive = False

    for sentence in sentences:
        # Separate explicitly contrasting clauses.
        clauses = re.split(
            r"\s*\b(?:but|however|whereas)\b\s*",
            sentence,
        )

        for clause in clauses:
            if not target.search(clause):
                continue

            has_negation = bool(re.search(
                r"\b(?:no|not|never|without)\b|"
                r"\b(?:unrelated example|mentioned only)\b",
                clause,
            ))

            if has_negation:
                negative = True
            else:
                positive = True

    # Fail closed when the same predicate is explicitly negated,
    # including when conflicting affirmative evidence also exists.
    return negative


def evaluate_condition_evidence_grounding(
    field: str,
    operator: str,
    value: Any,
    cited_eids: List[str],
    evidence_map: Optional[Dict[str, Any]],
    allowed_fields_norm: Set[str],
    log_source_str: str,
) -> Dict[str, Any]:
    """Deterministically evaluate field-level evidence grounding for a single condition (Task C4).

    Classifies into:
    - SUPPORTED
    - UNSUPPORTED
    - UNTRACEABLE
    - NOT_RECORDED
    """
    in_schema = bool(allowed_fields_norm and field.lower().strip() in allowed_fields_norm)
    telemetry_mapping = {
        "field": field,
        "log_source": log_source_str,
        "in_authoritative_schema": in_schema,
    }

    if evidence_map is None:
        return {
            "grounding_status": "NOT_RECORDED",
            "grounding_reason": "Context evidence item payloads were not recorded for this run.",
            "source_records": [],
            "telemetry_field_mapping": telemetry_mapping,
        }

    if not cited_eids:
        return {
            "grounding_status": "UNTRACEABLE",
            "grounding_reason": "Condition cites zero evidence IDs.",
            "source_records": [],
            "telemetry_field_mapping": telemetry_mapping,
        }

    missing_eids = [eid for eid in cited_eids if eid not in evidence_map]
    if missing_eids:
        return {
            "grounding_status": "UNTRACEABLE",
            "grounding_reason": f"Cited evidence ID(s) {missing_eids} do not exist in the context evidence bundle.",
            "source_records": [],
            "telemetry_field_mapping": telemetry_mapping,
        }

    source_records: List[Dict[str, Any]] = []
    val_str = str(value).lower().strip() if not isinstance(value, list) else " ".join(str(x).lower() for x in value)
    val_tokens = [
        tok for tok in re.split(r"[\s\\/\"',;:=]+", val_str)
        if len(tok) >= 2
    ]

    any_content_support = False
    unrelated_reasons: List[str] = []
    per_evidence_support: Dict[str, Dict[str, Any]] = {}

    for eid in cited_eids:
        ev = evidence_map.get(eid)
        if ev is None:
            per_evidence_support[eid] = {
                "evidence_support_status": "UNTRACEABLE",
                "reason": f"Cited evidence '{eid}' not found in context evidence bundle.",
            }
            continue
        ev_source = getattr(ev, "source", None) or (ev.get("source") if isinstance(ev, dict) else "unknown")
        ev_type_raw = (
            getattr(ev, "evidence_type", None)
            or (ev.get("evidence_type") if isinstance(ev, dict) else "")
            or ""
        )

        ev_type = str(
            getattr(ev_type_raw, "value", ev_type_raw)
        ).lower().strip()

        if ev_type.startswith("evidencetype."):
            ev_type = ev_type.split(".", 1)[1]
        ev_origin = getattr(ev, "candidate_origin", None) or (ev.get("candidate_origin") if isinstance(ev, dict) else "UNKNOWN")
        ev_norm = getattr(ev, "normalized_value", None) or (ev.get("normalized_value") if isinstance(ev, dict) else None)
        ev_raw = getattr(ev, "raw_value", None) or (ev.get("raw_value") if isinstance(ev, dict) else None)
        ev_ctx = getattr(ev, "context", None) or (ev.get("context") if isinstance(ev, dict) else None)

        combined_text = f"{ev_norm or ''} {ev_raw or ''} {ev_ctx or ''}".lower()

        # Fail closed when this evidence explicitly negates the
        # claimed process/encoded-command observation.
        if _explicitly_negated_process_claim(
            field, value, str(ev_ctx or ev_raw or ev_norm or "")
        ):
            neg_msg = (
                f"Evidence '{eid}' explicitly negates or disclaims "
                f"support for predicate '{field} {operator} {value}'."
            )
            unrelated_reasons.append(neg_msg)
            per_evidence_support[eid] = {
                "evidence_support_status": "NOT_SUPPORTING_NEGATED",
                "reason": neg_msg,
            }
            continue
        excerpt = (ev_ctx or ev_raw or ev_norm or "")[:180]

        source_records.append({
            "evidence_id": eid,
            "source": str(ev_source),
            "evidence_type": ev_type or "unknown",
            "candidate_origin": str(ev_origin),
            "normalized_value": ev_norm,
            "supporting_excerpt": excerpt,
        })

        field_lower = field.lower().strip()
        token_hit = any(t in combined_text for t in val_tokens) if val_tokens else False

        if field_lower in ("commandline", "image", "parentimage", "processname", "originalfilename"):
            # Match an executable by its explicit filename or
            # unambiguous stem, not by unrelated process keywords.
            executable_claim = (
                field_lower in ("image", "processname")
                and str(operator).lower().strip() in ("equals", "endswith")
                and isinstance(value, str)
                and value.lower().strip().endswith(".exe")
            )

            if executable_claim:
                import ntpath

                claimed_executable = ntpath.basename(
                    value.lower().strip().replace("/", "\\")
                )
                stem = claimed_executable[:-4]

                executable_pattern = (
                    r"(?<![a-z0-9_.-])"
                    + re.escape(stem)
                    + r"(?:\.exe)?(?![a-z0-9_.-])"
                )

                if not re.search(executable_pattern, combined_text):
                    unrel_msg = (
                        f"Evidence '{eid}' does not support "
                        f"executable '{claimed_executable}' "
                        f"for predicate '{field} {operator} {value}'."
                    )
                    unrelated_reasons.append(unrel_msg)
                    per_evidence_support[eid] = {
                        "evidence_support_status": "UNRELATED_OR_NOT_SUPPORTING",
                        "reason": unrel_msg,
                    }
                    continue

            has_proc_kw = any(
                kw in combined_text
                for kw in ("process", "command", "powershell", "schtasks", "certutil", "rundll32", "cmd", "image", "exec", "script", "binary", "task", "windows")
            )
            is_unrelated_domain = any(
                u_kw in combined_text for u_kw in ("named.conf", "bind9", "dns poisoning", "dns_query", "unrelated")
            ) and not token_hit and not has_proc_kw
            is_network_only_ioc = (
                ev_type == "indicator"
                and any(kw in combined_text for kw in ("c2", "ip", "dropper", "hosting", "traffic", "network"))
                and not has_proc_kw
                and not token_hit
            )
            if is_unrelated_domain or is_network_only_ioc or (
                not has_proc_kw and not token_hit and ev_type not in ("analytic", "behavior", "procedure", "technique")
            ):
                unrel_msg = f"Evidence '{eid}' ({ev_type}) content does not support process/command predicate '{field} {operator} {value}'."
                unrelated_reasons.append(unrel_msg)
                per_evidence_support[eid] = {
                    "evidence_support_status": "UNRELATED_OR_NOT_SUPPORTING",
                    "reason": unrel_msg,
                }
            else:
                any_content_support = True
                per_evidence_support[eid] = {
                    "evidence_support_status": "SUPPORTS_CLAIM",
                    "reason": f"Evidence '{eid}' content supports predicate '{field} {operator} {value}'.",
                }
        elif field_lower in ("destinationip", "sourceip", "destinationhostname", "destinationport"):
            has_net_kw = any(
                kw in combined_text
                for kw in ("ip", "network", "c2", "traffic", "connection", "http", "https", "port", "beacon", "outbound", "domain")
            )
            # For exact IP predicates, compare normalized indicator values
            # rather than relying on substring/token matching.
            exact_ip_mismatch = (
                field_lower in ("destinationip", "sourceip")
                and str(operator).lower().strip() == "equals"
                and ev_type == "indicator"
                and bool(ev_norm)
                and ev_norm.lower().strip() != val_str
            )

            if exact_ip_mismatch or (
                ev_type == "indicator"
                and ev_norm
                and ev_norm.lower().strip() != val_str
                and not token_hit
            ):
                unrel_msg = f"Indicator evidence '{eid}' has value '{ev_norm}' which conflicts with selector value '{value}'."
                unrelated_reasons.append(unrel_msg)
                per_evidence_support[eid] = {
                    "evidence_support_status": "UNRELATED_OR_NOT_SUPPORTING",
                    "reason": unrel_msg,
                }
            elif not has_net_kw and not token_hit:
                unrel_msg = f"Evidence '{eid}' lacks network/IP context supporting '{field} {operator} {value}'."
                unrelated_reasons.append(unrel_msg)
                per_evidence_support[eid] = {
                    "evidence_support_status": "UNRELATED_OR_NOT_SUPPORTING",
                    "reason": unrel_msg,
                }
            else:
                any_content_support = True
                per_evidence_support[eid] = {
                    "evidence_support_status": "SUPPORTS_CLAIM",
                    "reason": f"Evidence '{eid}' network/IP content supports predicate '{field} {operator} {value}'.",
                }
        elif field_lower in ("targetfilename", "creationutctime"):
            is_hash_indicator = (
                ev_type == "indicator"
                and bool(re.fullmatch(r"[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}", (ev_norm or "").strip().lower()))
            )
            if is_hash_indicator:
                unrel_msg = (
                    f"Indicator evidence '{eid}' is a cryptographic hash ('{ev_norm}'), "
                    f"not supporting filename/path predicate '{field} {operator} {value}'."
                )
                unrelated_reasons.append(unrel_msg)
                per_evidence_support[eid] = {
                    "evidence_support_status": "UNRELATED_OR_NOT_SUPPORTING",
                    "reason": unrel_msg,
                }
            elif field_lower == "targetfilename":
                import ntpath
                claimed_fname = ntpath.basename(val_str.replace("/", "\\"))
                fname_hit = bool(claimed_fname and len(claimed_fname) >= 3 and claimed_fname in combined_text)
                if not (fname_hit or token_hit):
                    unrel_msg = (
                        f"Evidence '{eid}' does not support file path/name '{value}' "
                        f"for predicate '{field} {operator} {value}'."
                    )
                    unrelated_reasons.append(unrel_msg)
                    per_evidence_support[eid] = {
                        "evidence_support_status": "UNRELATED_OR_NOT_SUPPORTING",
                        "reason": unrel_msg,
                    }
                else:
                    any_content_support = True
                    per_evidence_support[eid] = {
                        "evidence_support_status": "SUPPORTS_CLAIM",
                        "reason": f"Evidence '{eid}' supports file predicate '{field} {operator} {value}'.",
                    }
            else:
                if token_hit:
                    any_content_support = True
                    per_evidence_support[eid] = {
                        "evidence_support_status": "SUPPORTS_CLAIM",
                        "reason": f"Evidence '{eid}' supports file timestamp predicate '{field} {operator} {value}'.",
                    }
                else:
                    unrel_msg = f"Evidence '{eid}' lacks support for '{field} {operator} {value}'."
                    unrelated_reasons.append(unrel_msg)
                    per_evidence_support[eid] = {
                        "evidence_support_status": "UNRELATED_OR_NOT_SUPPORTING",
                        "reason": unrel_msg,
                    }
        elif field_lower in ("targetobject", "details", "eventtype"):
            has_reg_hive_token = bool(
                re.search(r"\b(?:hklm|hkcu|hkcr|hku|hkcc|hkey_|currentversion\\run)\b", combined_text)
            )
            if field_lower == "targetobject":
                sub_parts = [p for p in re.split(r"[\\/]+", val_str) if len(p) >= 3 and p not in ("hklm", "hkcu", "software", "microsoft", "windows", "currentversion")]
                specific_hit = any(sp in combined_text for sp in sub_parts) if sub_parts else token_hit
                if not (has_reg_hive_token or specific_hit) or not specific_hit:
                    unrel_msg = f"Evidence '{eid}' does not support registry path '{value}' for '{field}'."
                    unrelated_reasons.append(unrel_msg)
                    per_evidence_support[eid] = {
                        "evidence_support_status": "UNRELATED_OR_NOT_SUPPORTING",
                        "reason": unrel_msg,
                    }
                else:
                    any_content_support = True
                    per_evidence_support[eid] = {
                        "evidence_support_status": "SUPPORTS_CLAIM",
                        "reason": f"Evidence '{eid}' supports registry path predicate '{field} {operator} {value}'.",
                    }
            else:
                # Never treat a bare registry path as evidence for an unsupported registry Details or EventType value
                exact_val_hit = bool(val_str and val_str in combined_text) or token_hit
                if not exact_val_hit:
                    unrel_msg = f"Evidence '{eid}' does not explicitly support '{field}={value}'."
                    unrelated_reasons.append(unrel_msg)
                    per_evidence_support[eid] = {
                        "evidence_support_status": "UNRELATED_OR_NOT_SUPPORTING",
                        "reason": unrel_msg,
                    }
                else:
                    any_content_support = True
                    per_evidence_support[eid] = {
                        "evidence_support_status": "SUPPORTS_CLAIM",
                        "reason": f"Evidence '{eid}' supports registry predicate '{field} {operator} {value}'.",
                    }
        elif field_lower in ("queryname", "queryresults", "querystatus"):
            if field_lower == "queryname":
                clean_q = val_str.lstrip("*.")
                dom_hit = bool(clean_q and clean_q in combined_text) or token_hit
                if ev_type == "indicator" and ev_norm and clean_q and clean_q not in ev_norm.lower() and ev_norm.lower() not in val_str:
                    unrel_msg = f"Indicator '{eid}' ('{ev_norm}') conflicts with DNS QueryName '{value}'."
                    unrelated_reasons.append(unrel_msg)
                    per_evidence_support[eid] = {
                        "evidence_support_status": "UNRELATED_OR_NOT_SUPPORTING",
                        "reason": unrel_msg,
                    }
                elif not dom_hit:
                    unrel_msg = f"Evidence '{eid}' does not support DNS QueryName '{value}'."
                    unrelated_reasons.append(unrel_msg)
                    per_evidence_support[eid] = {
                        "evidence_support_status": "UNRELATED_OR_NOT_SUPPORTING",
                        "reason": unrel_msg,
                    }
                else:
                    any_content_support = True
                    per_evidence_support[eid] = {
                        "evidence_support_status": "SUPPORTS_CLAIM",
                        "reason": f"Evidence '{eid}' supports DNS QueryName '{value}'.",
                    }
            else:
                # Never treat a domain indicator alone as evidence for arbitrary QueryResults / QueryStatus
                val_explicit = bool(val_str and val_str in combined_text)
                if not val_explicit:
                    unrel_msg = f"Evidence '{eid}' does not support DNS response/status value '{value}' for '{field}'."
                    unrelated_reasons.append(unrel_msg)
                    per_evidence_support[eid] = {
                        "evidence_support_status": "UNRELATED_OR_NOT_SUPPORTING",
                        "reason": unrel_msg,
                    }
                else:
                    any_content_support = True
                    per_evidence_support[eid] = {
                        "evidence_support_status": "SUPPORTS_CLAIM",
                        "reason": f"Evidence '{eid}' supports DNS field '{field}={value}'.",
                    }
        elif field_lower in ("sourceimage", "targetimage", "grantedaccess", "calltrace"):
            if field_lower in ("sourceimage", "targetimage"):
                import ntpath
                claimed_exe = ntpath.basename(val_str.replace("/", "\\"))
                stem = claimed_exe[:-4] if claimed_exe.endswith(".exe") else claimed_exe
                exe_pat = r"(?<![a-z0-9_.-])" + re.escape(stem) + r"(?:\.exe)?(?![a-z0-9_.-])" if stem else ""
                has_hit = bool(exe_pat and re.search(exe_pat, combined_text)) or token_hit
                if not has_hit:
                    unrel_msg = f"Evidence '{eid}' does not support '{field}={value}'."
                    unrelated_reasons.append(unrel_msg)
                    per_evidence_support[eid] = {
                        "evidence_support_status": "UNRELATED_OR_NOT_SUPPORTING",
                        "reason": unrel_msg,
                    }
                else:
                    any_content_support = True
                    per_evidence_support[eid] = {
                        "evidence_support_status": "SUPPORTS_CLAIM",
                        "reason": f"Evidence '{eid}' supports '{field} {operator} {value}'.",
                    }
            elif field_lower == "grantedaccess":
                # Require exact hex/constant access mask present in cited evidence (never fabricate 0x1010)
                mask_present = bool(val_str and re.search(r"(?<![0-9a-zA-Z])" + re.escape(val_str) + r"(?![0-9a-zA-Z])", combined_text))
                if not mask_present:
                    unrel_msg = f"Evidence '{eid}' does not contain explicit GrantedAccess mask '{value}'."
                    unrelated_reasons.append(unrel_msg)
                    per_evidence_support[eid] = {
                        "evidence_support_status": "UNRELATED_OR_NOT_SUPPORTING",
                        "reason": unrel_msg,
                    }
                else:
                    any_content_support = True
                    per_evidence_support[eid] = {
                        "evidence_support_status": "SUPPORTS_CLAIM",
                        "reason": f"Evidence '{eid}' contains explicit GrantedAccess '{value}'.",
                    }
            else:
                if token_hit:
                    any_content_support = True
                    per_evidence_support[eid] = {
                        "evidence_support_status": "SUPPORTS_CLAIM",
                        "reason": f"Evidence '{eid}' supports '{field} {operator} {value}'.",
                    }
                else:
                    unrel_msg = f"Evidence '{eid}' does not support '{field} {operator} {value}'."
                    unrelated_reasons.append(unrel_msg)
                    per_evidence_support[eid] = {
                        "evidence_support_status": "UNRELATED_OR_NOT_SUPPORTING",
                        "reason": unrel_msg,
                    }
        else:
            if token_hit or ev_type in ("analytic", "behavior", "procedure", "technique"):
                any_content_support = True
                per_evidence_support[eid] = {
                    "evidence_support_status": "SUPPORTS_CLAIM",
                    "reason": f"Evidence '{eid}' supports predicate '{field} {operator} {value}'.",
                }
            else:
                unrel_msg = f"Evidence '{eid}' does not contain supporting content for '{field} {operator} {value}'."
                unrelated_reasons.append(unrel_msg)
                per_evidence_support[eid] = {
                    "evidence_support_status": "UNRELATED_OR_NOT_SUPPORTING",
                    "reason": unrel_msg,
                }

    if not in_schema:
        return {
            "grounding_status": "UNSUPPORTED",
            "grounding_reason": f"Field '{field}' is not in authoritative telemetry schema.",
            "source_records": source_records,
            "telemetry_field_mapping": telemetry_mapping,
            "per_evidence_support": per_evidence_support,
        }

    if not any_content_support:
        return {
            "grounding_status": "UNSUPPORTED",
            "grounding_reason": "; ".join(unrelated_reasons) if unrelated_reasons else f"Cited evidence {cited_eids} does not support predicate.",
            "source_records": source_records,
            "telemetry_field_mapping": telemetry_mapping,
            "per_evidence_support": per_evidence_support,
        }

    return {
        "grounding_status": "SUPPORTED",
        "grounding_reason": f"Supported by cited evidence {cited_eids} and mapped to schema field '{field}'.",
        "source_records": source_records,
        "telemetry_field_mapping": telemetry_mapping,
        "per_evidence_support": per_evidence_support,
    }


class DetectionSpecValidator:
    """Deterministically validates evidence citations, ATT&CK grounding, telemetry support, identity binding, and anti-leakage."""

    SUPPORTED_CONDITION_CONTRACT_VERSIONS: Set[str] = {"aligned_v1", "historical_unaligned"}

    def __init__(self, *, condition_contract_version: str = "aligned_v1") -> None:
        if condition_contract_version not in self.SUPPORTED_CONDITION_CONTRACT_VERSIONS:
            raise ValueError(
                f"Unsupported condition_contract_version '{condition_contract_version}'. "
                f"Supported: {sorted(self.SUPPORTED_CONDITION_CONTRACT_VERSIONS)}"
            )
        self.condition_contract_version = condition_contract_version
        self.last_field_decisions: List[Dict[str, Any]] = []
        self.last_applied_constraints: List[Dict[str, Any]] = []

    def validate(
        self,
        spec: DetectionSpecification,
        context: DetectionGenerationContext,
    ) -> Tuple[ValidationStatus, List[str], float]:
        """Validate specification against bounded context and return (status, messages, validated_confidence)."""
        status, messages, conf, decisions = self.validate_detailed(spec, context)
        self.last_field_decisions = decisions
        return status, messages, conf

    def validate_detailed(
        self,
        spec: DetectionSpecification,
        context: DetectionGenerationContext,
    ) -> Tuple[ValidationStatus, List[str], float, List[Dict[str, Any]]]:
        """Validate specification against bounded context and return (status, messages, validated_confidence, field_decisions)."""
        messages: List[str] = []
        field_decisions: List[Dict[str, Any]] = []
        is_rejected = False
        needs_revision = False

        # Invocation-local criterion traces initialized to NOT_EXECUTED
        criterion_traces: Dict[str, Dict[str, Any]] = {
            "C1_ANTI_LEAKAGE": {
                "constraint_id": "C1_ANTI_LEAKAGE",
                "name": "Anti-Leakage & Forbidden Metadata Gate",
                "status": "NOT_EXECUTED",
                "reason": "Check not executed.",
                "evaluated_component_ids": [],
                "evaluated_evidence_ids": [],
            },
            "C2_IDENTITY_BINDING": {
                "constraint_id": "C2_IDENTITY_BINDING",
                "name": "Ticket & Evidence Bundle Identity Binding",
                "status": "NOT_EXECUTED",
                "reason": "Check not executed.",
                "evaluated_component_ids": [],
                "evaluated_evidence_ids": [],
            },
            "C3_EVIDENCE_ID_REFERENTIAL": {
                "constraint_id": "C3_EVIDENCE_ID_REFERENTIAL",
                "name": "Evidence ID Referential Integrity",
                "status": "NOT_EXECUTED",
                "reason": "Check not executed.",
                "evaluated_component_ids": [],
                "evaluated_evidence_ids": [],
            },
            "C4_EVIDENCE_SET_UNION_INVARIANT": {
                "constraint_id": "C4_EVIDENCE_SET_UNION_INVARIANT",
                "name": "Top-Level vs Component Evidence Set-Union Invariant",
                "status": "NOT_EXECUTED",
                "reason": "Check not executed.",
                "evaluated_component_ids": [],
                "evaluated_evidence_ids": [],
            },
            "C5_TELEMETRY_FIELD_WHITELIST": {
                "constraint_id": "C5_TELEMETRY_FIELD_WHITELIST",
                "name": "Authoritative Telemetry Field Whitelist",
                "status": "NOT_EXECUTED",
                "reason": "Check not executed.",
                "evaluated_component_ids": [],
                "evaluated_evidence_ids": [],
            },
            "C6_CONDITION_SYNTAX_AND_NON_CONTRADICTION": {
                "constraint_id": "C6_CONDITION_SYNTAX_AND_NON_CONTRADICTION",
                "name": "Condition Expression Syntax & Non-Contradiction Gate",
                "status": "NOT_EXECUTED",
                "reason": "Check not executed.",
                "evaluated_component_ids": [],
                "evaluated_evidence_ids": [],
            },
            "C7_ATTACK_STIX_AUTHORITY": {
                "constraint_id": "C7_ATTACK_STIX_AUTHORITY",
                "name": "MITRE ATT&CK STIX 2.1 Grounding & Authority",
                "status": "NOT_EXECUTED",
                "reason": "Check not executed.",
                "evaluated_component_ids": [],
                "evaluated_evidence_ids": [],
            },
            "C8_LOGSOURCE_GROUNDING": {
                "constraint_id": "C8_LOGSOURCE_GROUNDING",
                "name": "LogSource Category/Product/Service Grounding",
                "status": "NOT_EXECUTED",
                "reason": "Check not executed.",
                "evaluated_component_ids": [],
                "evaluated_evidence_ids": [],
            },
            "C9_OPERATOR_VALUE_SEMANTICS": {
                "constraint_id": "C9_OPERATOR_VALUE_SEMANTICS",
                "name": "Operator & Value Type/Wildcard Semantics",
                "status": "NOT_EXECUTED",
                "reason": "Check not executed.",
                "evaluated_component_ids": [],
                "evaluated_evidence_ids": [],
            },
            "C10_EVIDENCE_CONTENT_CLAIM_SUPPORT": {
                "constraint_id": "C10_EVIDENCE_CONTENT_CLAIM_SUPPORT",
                "name": "Field-Level Evidence Content & Indicator Claim Support",
                "status": "NOT_EXECUTED",
                "reason": "Check not executed.",
                "evaluated_component_ids": [],
                "evaluated_evidence_ids": [],
            },
        }

        # -------------------------------------------------------------
        # 1. Anti-Leakage & Forbidden Evaluation Metadata Check
        # -------------------------------------------------------------
        spec_dict = spec.model_dump()
        serialized_str = str(spec_dict).lower()
        forbidden_found = [k for k in FORBIDDEN_EVALUATION_KEYS if k in serialized_str]
        if forbidden_found:
            for forbidden_k in forbidden_found:
                messages.append(f"Forbidden evaluation metadata '{forbidden_k}' detected in DetectionSpecification.")
            is_rejected = True
            criterion_traces["C1_ANTI_LEAKAGE"].update({
                "status": "FAIL",
                "reason": f"Forbidden evaluation metadata detected: {sorted(forbidden_found)}",
                "evaluated_component_ids": ["spec.metadata"],
                "evaluated_evidence_ids": [],
            })
        else:
            criterion_traces["C1_ANTI_LEAKAGE"].update({
                "status": "PASS",
                "reason": "No forbidden evaluation metadata detected.",
                "evaluated_component_ids": ["spec.metadata"],
                "evaluated_evidence_ids": [],
            })

        # -------------------------------------------------------------
        # 2. Output Identity Binding (LLM-1.1)
        # -------------------------------------------------------------
        c2_fails: List[str] = []
        if spec.ticket_id != context.ticket.ticket_id:
            c2_fails.append(
                f"Ticket identity mismatch: specification ticket_id '{spec.ticket_id}' "
                f"does not match context ticket_id '{context.ticket.ticket_id}'."
            )
            is_rejected = True

        expected_bundle_id = context.evidence_bundle_summary.get("bundle_id")
        if expected_bundle_id and spec.evidence_bundle_id != expected_bundle_id:
            c2_fails.append(
                f"Evidence bundle identity mismatch: specification evidence_bundle_id '{spec.evidence_bundle_id}' "
                f"does not match context evidence_bundle_id '{expected_bundle_id}'."
            )
            is_rejected = True

        messages.extend(c2_fails)
        criterion_traces["C2_IDENTITY_BINDING"].update({
            "status": "FAIL" if c2_fails else "PASS",
            "reason": "; ".join(c2_fails) if c2_fails else "Ticket and evidence bundle identities bind strictly to context.",
            "evaluated_component_ids": ["spec.ticket_id", "spec.evidence_bundle_id"],
            "evaluated_evidence_ids": [],
        })

        # -------------------------------------------------------------
        # 3. Evidence ID Integrity (Referential Validity)
        # -------------------------------------------------------------
        evidence_map: Dict[str, Any] = {ev.evidence_id: ev for ev in context.evidence_items}
        context_evidence_ids: Set[str] = set(evidence_map.keys())

        # Collect all evidence IDs cited across the specification
        all_component_ids = [s.selection_id for s in spec.selection_conditions] + [f.filter_id for f in spec.filters]
        cited_evidence_ids: Set[str] = set(spec.evidence_ids)
        for tech in spec.attack_techniques:
            cited_evidence_ids.update(tech.evidence_ids)
        for sel in spec.selection_conditions:
            cited_evidence_ids.update(sel.evidence_ids)
        for flt in spec.filters:
            cited_evidence_ids.update(flt.evidence_ids)
        cited_evidence_ids.update(spec.log_source.source_evidence_ids)

        unknown_eids = cited_evidence_ids - context_evidence_ids
        if unknown_eids:
            for eid in sorted(unknown_eids):
                messages.append(f"Unknown evidence ID '{eid}' cited in specification: not present in evidence bundle.")
            is_rejected = True
            criterion_traces["C3_EVIDENCE_ID_REFERENTIAL"].update({
                "status": "FAIL",
                "reason": f"Unknown evidence ID(s) cited in specification: {sorted(unknown_eids)}",
                "evaluated_component_ids": all_component_ids,
                "evaluated_evidence_ids": sorted(cited_evidence_ids),
            })
        else:
            criterion_traces["C3_EVIDENCE_ID_REFERENTIAL"].update({
                "status": "PASS",
                "reason": "All cited evidence IDs resolve in authoritative bundle.",
                "evaluated_component_ids": all_component_ids,
                "evaluated_evidence_ids": sorted(cited_evidence_ids),
            })

        # -------------------------------------------------------------
        # 4. Top-Level Evidence List Consistency (LLM-1.1)
        # -------------------------------------------------------------
        constituent_eids: Set[str] = set()
        for tech in spec.attack_techniques:
            constituent_eids.update(tech.evidence_ids)
        for sel in spec.selection_conditions:
            constituent_eids.update(sel.evidence_ids)
        for flt in spec.filters:
            constituent_eids.update(flt.evidence_ids)
        constituent_eids.update(spec.log_source.source_evidence_ids)

        top_level_eids = set(spec.evidence_ids)
        if top_level_eids != constituent_eids:
            missing = constituent_eids - top_level_eids
            extra = top_level_eids - constituent_eids
            diff_parts = []
            if missing:
                diff_parts.append(f"missing from top-level: {sorted(missing)}")
            if extra:
                diff_parts.append(f"extra in top-level not cited in any component: {sorted(extra)}")
            reason_msg = f"Top-level evidence_ids inconsistency: does not match union of constituent citations ({'; '.join(diff_parts)})."
            messages.append(reason_msg)
            needs_revision = True
            criterion_traces["C4_EVIDENCE_SET_UNION_INVARIANT"].update({
                "status": "FAIL",
                "reason": reason_msg,
                "evaluated_component_ids": ["spec.evidence_ids"] + all_component_ids,
                "evaluated_evidence_ids": sorted(top_level_eids),
            })
        else:
            criterion_traces["C4_EVIDENCE_SET_UNION_INVARIANT"].update({
                "status": "PASS",
                "reason": "Top-level evidence IDs exactly match component citation union.",
                "evaluated_component_ids": ["spec.evidence_ids"] + all_component_ids,
                "evaluated_evidence_ids": sorted(top_level_eids),
            })

        # -------------------------------------------------------------
        # 5. Required Field & Telemetry Grounding (LLM-1.1 & B1 Single-Category Coherence)
        # -------------------------------------------------------------
        authoritative_required_fields = context.detection_context.get("required_fields", [])
        spec_cat_norm = (spec.log_source.category or "").lower().strip()
        raw_cat_allowed_map = context.detection_context.get("category_allowed_fields")
        if isinstance(raw_cat_allowed_map, dict) and spec_cat_norm:
            norm_cat_allowed = {
                str(k).lower().strip(): list(v)
                for k, v in raw_cat_allowed_map.items()
                if isinstance(v, list)
            }
            if spec_cat_norm in norm_cat_allowed:
                authoritative_required_fields = norm_cat_allowed[spec_cat_norm]
        allowed_fields_norm: Set[str] = {
            f.lower().strip() for f in authoritative_required_fields if isinstance(f, str)
        }

        c5_fails: List[str] = []
        evaluated_fields = [rf for rf in spec.required_fields] + [s.field for s in spec.selection_conditions] + [f.field for f in spec.filters]
        if not allowed_fields_norm:
            if spec.required_fields or spec.selection_conditions or spec.filters:
                c5_fails.append(
                    "No authoritative required_fields defined in detection_context; ungrounded telemetry fields cannot be verified."
                )
                messages.append(c5_fails[-1])
                needs_revision = True
            for rf in spec.required_fields:
                field_decisions.append({
                    "field": rf,
                    "component_type": "required_field",
                    "condition_id": None,
                    "operator": None,
                    "value": None,
                    "log_source": spec.log_source.category or spec.log_source.product or "process_creation",
                    "decision": "REJECTED",
                    "reason": "No authoritative required_fields defined in detection_context; field cannot be verified.",
                    "evidence_ids": list(spec.evidence_ids),
                })
        else:
            for rf in spec.required_fields:
                is_rf_allowed = rf.lower().strip() in allowed_fields_norm
                if not is_rf_allowed:
                    c5_fails.append(
                        f"Required field '{rf}' is not grounded in authoritative context required_fields: {list(authoritative_required_fields)}."
                    )
                    messages.append(c5_fails[-1])
                    needs_revision = True
                field_decisions.append({
                    "field": rf,
                    "component_type": "required_field",
                    "condition_id": None,
                    "operator": None,
                    "value": None,
                    "log_source": spec.log_source.category or spec.log_source.product or "process_creation",
                    "decision": "ACCEPTED" if is_rf_allowed else "REJECTED",
                    "reason": "Grounded in authoritative detection context required_fields" if is_rf_allowed else f"Required field '{rf}' is not grounded in authoritative context: {list(authoritative_required_fields)}",
                    "evidence_ids": list(spec.evidence_ids),
                })

            for sel in spec.selection_conditions:
                if sel.field.lower().strip() not in allowed_fields_norm:
                    c5_fails.append(
                        f"Selection condition '{sel.selection_id}' references unknown telemetry field '{sel.field}'. Allowed fields: {list(authoritative_required_fields)}."
                    )
                    messages.append(c5_fails[-1])
                    needs_revision = True

            for flt in spec.filters:
                if flt.field.lower().strip() not in allowed_fields_norm:
                    c5_fails.append(
                        f"Filter condition '{flt.filter_id}' references unknown telemetry field '{flt.field}'. Allowed fields: {list(authoritative_required_fields)}."
                    )
                    messages.append(c5_fails[-1])
                    needs_revision = True

        criterion_traces["C5_TELEMETRY_FIELD_WHITELIST"].update({
            "status": "FAIL" if c5_fails else "PASS",
            "reason": "; ".join(c5_fails) if c5_fails else "All condition fields exist in authoritative schema whitelist.",
            "evaluated_component_ids": evaluated_fields,
            "evaluated_evidence_ids": [],
        })

        # -------------------------------------------------------------
        # 6. Condition Referential Integrity & Identifier Uniqueness (LLM-1.1)
        # -------------------------------------------------------------
        c6_fails: List[str] = []
        declared_selection_ids = [s.selection_id for s in spec.selection_conditions]
        declared_filter_ids = [f.filter_id for f in spec.filters]
        all_declared_ids = declared_selection_ids + declared_filter_ids
        all_declared_set = set(all_declared_ids)

        if len(all_declared_ids) != len(all_declared_set):
            seen: Set[str] = set()
            duplicates: Set[str] = set()
            for cid in all_declared_ids:
                if cid in seen:
                    duplicates.add(cid)
                seen.add(cid)
            c6_fails.append(f"Duplicate condition identifier(s) detected: {sorted(duplicates)}.")
            messages.append(c6_fails[-1])
            needs_revision = True

        for cid in all_declared_ids:
            if not IDENTIFIER_PATTERN.match(cid):
                c6_fails.append(
                    f"Invalid condition identifier '{cid}': must match pattern '^[a-zA-Z0-9_]+$'."
                )
                messages.append(c6_fails[-1])
                needs_revision = True

        cond_str = (spec.condition or "").strip()
        if not cond_str or cond_str.lower() == "none":
            if spec.selection_conditions:
                c6_fails.append("Condition expression is empty or 'none' despite presence of selection conditions.")
                messages.append(c6_fails[-1])
                needs_revision = True
        else:
            if self.condition_contract_version == "historical_unaligned":
                hist_keywords = {
                    "and", "or", "not", "all", "any", "of", "them",
                    "selection", "filter", "filters", "selections",
                    "1", "2", "3", "4", "5", "true", "false",
                }
                all_declared_set = set(declared_selection_ids) | set(declared_filter_ids)
                for tok in re.findall(r"[A-Za-z0-9_*]+", cond_str):
                    if tok.lower() in hist_keywords or tok.isdigit():
                        continue
                    if tok.endswith("*"):
                        prefix = tok[:-1]
                        if not any(did.startswith(prefix) for did in all_declared_set):
                            c6_fails.append(f"Condition wildcard '{tok}' does not match any declared selection.")
                            messages.append(c6_fails[-1])
                            needs_revision = True
                    elif tok not in all_declared_set:
                        c6_fails.append(
                            f"Condition expression references unknown identifier '{tok}'. Declared selections: {sorted(all_declared_set)}."
                        )
                        messages.append(c6_fails[-1])
                        needs_revision = True
            else:
                from backend.rule_generation.sigma_compiler import validate_condition_expression_contract

                _final_cond, cond_issues = validate_condition_expression_contract(
                    cond_str,
                    declared_selection_ids,
                    declared_filter_ids,
                )
                for ci in cond_issues:
                    c6_fails.append(ci["message"])
                    messages.append(ci["message"])
                    needs_revision = True

        # 6b. Contradictory Detection Conditions Check (APP-4.4C Task C7)
        contradiction_msgs, contradicting_ids = _detect_contradictory_conditions(spec)
        if contradiction_msgs:
            messages.extend(contradiction_msgs)
            c6_fails.extend(contradiction_msgs)
            needs_revision = True

        criterion_traces["C6_CONDITION_SYNTAX_AND_NON_CONTRADICTION"].update({
            "status": "FAIL" if c6_fails else "PASS",
            "reason": "; ".join(c6_fails) if c6_fails else "Condition boolean syntax is valid and non-contradictory.",
            "evaluated_component_ids": ["spec.condition"] + all_component_ids,
            "evaluated_evidence_ids": [],
        })

        # -------------------------------------------------------------
        # 7. ATT&CK Technique Grounding & Authority (LLM-1.1)
        # -------------------------------------------------------------
        grounded_tech_ids: Set[str] = set()
        attack_authority: Dict[str, Dict[str, Any]] = {}

        for atk in context.grounded_attacks:
            atk_id = atk.get("attack_id")
            if atk_id:
                aid_upper = atk_id.upper().strip()
                grounded_tech_ids.add(aid_upper)
                attack_authority[aid_upper] = atk

        for ref in context.ticket.attack_references:
            aid_ref = ref.attack_id.upper().strip()
            grounded_tech_ids.add(aid_ref)

        det_ctx_techniques = context.detection_context.get("attack_techniques", [])
        for dt in det_ctx_techniques:
            if isinstance(dt, str):
                grounded_tech_ids.add(dt.upper().strip())

        for aid, name in context.detection_context.get("attack_technique_names", {}).items():
            aid_norm = aid.upper().strip()
            if aid_norm not in attack_authority:
                attack_authority[aid_norm] = {"technique_name": name}
            elif not attack_authority[aid_norm].get("technique_name"):
                attack_authority[aid_norm]["technique_name"] = name

        c7_fails: List[str] = []
        c7_failure_type: Optional[str] = None
        for tech in spec.attack_techniques:
            # Check format
            if not ATTACK_ID_PATTERN.match(tech.attack_id):
                fail_msg = f"Malformed ATT&CK technique ID '{tech.attack_id}': violates pattern ^T\\d{{4}}(?:\\.\\d{{3}})?$."
                messages.append(fail_msg)
                c7_fails.append(fail_msg)
                if not c7_failure_type:
                    c7_failure_type = "MALFORMED_ID"
                is_rejected = True
                continue

            tech_upper = tech.attack_id.upper().strip()
            if tech_upper not in grounded_tech_ids:
                fail_msg = f"Unsupported ATT&CK technique ID '{tech.attack_id}': not grounded in ticket or evidence bundle."
                messages.append(fail_msg)
                c7_fails.append(fail_msg)
                if not c7_failure_type:
                    c7_failure_type = "UNSUPPORTED_ID"
                needs_revision = True

            # Authority check: legacy ID (e.g. T1086) vs authoritative (T1059.001)
            if tech_upper == "T1086" and "T1059.001" in grounded_tech_ids:
                fail_msg = "Deprecated legacy technique ID 'T1086' cited: MITRE ATT&CK Enterprise STIX 2.1 authoritative grounding requires 'T1059.001'."
                messages.append(fail_msg)
                c7_fails.append(fail_msg)
                if not c7_failure_type:
                    c7_failure_type = "LEGACY_DEPRECATED_ID"
                needs_revision = True

            auth = attack_authority.get(tech_upper)
            if auth:
                auth_name = auth.get("technique_name")
                if auth_name:
                    norm_spec_name = tech.technique_name.strip().lower()
                    norm_auth_name = auth_name.strip().lower()
                    if norm_spec_name != norm_auth_name and norm_auth_name not in norm_spec_name and norm_spec_name not in norm_auth_name:
                        fail_msg = (
                            f"Authoritative ATT&CK name mismatch for '{tech.attack_id}': "
                            f"specification has '{tech.technique_name}', authoritative name is '{auth_name}'."
                        )
                        messages.append(fail_msg)
                        c7_fails.append(fail_msg)
                        if not c7_failure_type:
                            c7_failure_type = "NAME_MISMATCH"
                        needs_revision = True

                if "is_subtechnique" in auth:
                    if tech.subtechnique != auth["is_subtechnique"]:
                        fail_msg = (
                            f"Subtechnique flag mismatch for '{tech.attack_id}': "
                            f"spec has subtechnique={tech.subtechnique}, authoritative is {auth['is_subtechnique']}."
                        )
                        messages.append(fail_msg)
                        c7_fails.append(fail_msg)
                        if not c7_failure_type:
                            c7_failure_type = "SUBTECHNIQUE_FLAG_MISMATCH"
                        needs_revision = True

                if auth.get("parent_technique_id"):
                    exp_parent = auth["parent_technique_id"].upper().strip()
                    spec_parent = (tech.parent_technique_id or "").upper().strip()
                    if spec_parent != exp_parent:
                        fail_msg = (
                            f"Parent technique mismatch for '{tech.attack_id}': "
                            f"spec has parent '{tech.parent_technique_id}', authoritative is '{auth['parent_technique_id']}'."
                        )
                        messages.append(fail_msg)
                        c7_fails.append(fail_msg)
                        if not c7_failure_type:
                            c7_failure_type = "PARENT_HIERARCHY_MISMATCH"
                        needs_revision = True

                if auth.get("revoked", False) and not tech.revoked:
                    fail_msg = f"Technique '{tech.attack_id}' is marked revoked in MITRE ATT&CK STIX 2.1; specification must preserve revoked status."
                    messages.append(fail_msg)
                    c7_fails.append(fail_msg)
                    if not c7_failure_type:
                        c7_failure_type = "REVOKED_TECHNIQUE"
                    needs_revision = True

                if auth.get("deprecated", False) and not tech.deprecated:
                    fail_msg = f"Technique '{tech.attack_id}' is marked deprecated in MITRE ATT&CK STIX 2.1; specification must preserve deprecated status."
                    messages.append(fail_msg)
                    c7_fails.append(fail_msg)
                    if not c7_failure_type:
                        c7_failure_type = "DEPRECATED_TECHNIQUE"
                    needs_revision = True

            # Claim-support check: evidence cited for technique must support that technique
            for eid in tech.evidence_ids:
                ev = evidence_map.get(eid)
                if ev:
                    ev_attack_id = None
                    if hasattr(ev, "provenance_summary") and isinstance(ev.provenance_summary, dict):
                        ev_attack_id = ev.provenance_summary.get("attack_id")
                    if not ev_attack_id and hasattr(ev, "normalized_value") and ev.normalized_value:
                        if ATTACK_ID_PATTERN.match(ev.normalized_value.strip().upper()):
                            ev_attack_id = ev.normalized_value.strip().upper()
                    if ev_attack_id and ev_attack_id.upper() != tech_upper:
                        fail_msg = (
                            f"Claim mismatch: technique '{tech.attack_id}' cites evidence '{eid}' "
                            f"which supports different technique '{ev_attack_id}' (not claim-supporting)."
                        )
                        messages.append(fail_msg)
                        c7_fails.append(fail_msg)
                        if not c7_failure_type:
                            c7_failure_type = "TECHNIQUE_CLAIM_MISMATCH"
                        needs_revision = True
                    elif ev.evidence_type == "indicator" and not ev_attack_id:
                        fail_msg = (
                            f"Claim support gap: technique '{tech.attack_id}' cites evidence '{eid}' "
                            f"which is an indicator observation without ATT&CK technique metadata."
                        )
                        messages.append(fail_msg)
                        c7_fails.append(fail_msg)
                        if not c7_failure_type:
                            c7_failure_type = "TECHNIQUE_CLAIM_GAP"
                        needs_revision = True

        criterion_traces["C7_ATTACK_STIX_AUTHORITY"].update({
            "status": "FAIL" if c7_fails else "PASS",
            "reason": "; ".join(c7_fails) if c7_fails else "ATT&CK techniques grounded in authoritative threat context.",
            "failure_type": c7_failure_type,
            "evaluated_component_ids": [getattr(at, "attack_id", "") for at in spec.attack_techniques],
            "evaluated_evidence_ids": [eid for at in spec.attack_techniques for eid in at.evidence_ids],
        })

        # -------------------------------------------------------------
        # 8. Log Source Grounding & Telemetry Anti-Hallucination (LLM-1.1)
        # -------------------------------------------------------------
        c8_fails: List[str] = []
        if not spec.log_source.has_identifying_field():
            c8_fails.append("Log source missing identifying telemetry fields (category, product, service, or dataset).")
            messages.append(c8_fails[-1])
            needs_revision = True

        supported_log_sources: Set[str] = {
            ls.lower().strip() for ls in context.detection_context.get("required_log_sources", []) if isinstance(ls, str)
        }
        supported_platforms: Set[str] = {
            p.lower().strip() for p in context.detection_context.get("platforms", []) if isinstance(p, str)
        }
        has_explicit_compatible_datasets = (
            "compatible_datasets" in context.detection_context or "datasets" in context.detection_context
        )
        raw_datasets = (
            context.detection_context.get("compatible_datasets")
            if "compatible_datasets" in context.detection_context
            else context.detection_context.get("datasets", [])
        )
        supported_datasets: Set[str] = {
            d.lower().strip() for d in (raw_datasets or []) if isinstance(d, str)
        }
        has_explicit_compatible_services = "compatible_services" in context.detection_context
        raw_services = context.detection_context.get("compatible_services") or []
        supported_services: Set[str] = {
            s.lower().strip() for s in raw_services if isinstance(s, str)
        }

        # Absence of authoritative log-source context MUST prevent VERIFIED status
        if not supported_log_sources and not supported_platforms and not supported_datasets:
            c8_fails.append("Absence of authoritative log-source context in evidence bundle prevents verification of log source.")
            messages.append(c8_fails[-1])
            needs_revision = True
            has_log_source_support = False
        else:
            has_log_source_support = True

            # Product dimension validation
            if spec.log_source.product:
                prod_norm = spec.log_source.product.lower().strip()
                if supported_platforms and prod_norm not in supported_platforms and not any(prod_norm in s for s in supported_platforms):
                    if not any(prod_norm in ls for ls in supported_log_sources):
                        c8_fails.append(
                            f"Hallucinated log source: product '{spec.log_source.product}' is not supported by detection context platforms {list(supported_platforms)}."
                        )
                        messages.append(c8_fails[-1])
                        is_rejected = True
                        has_log_source_support = False

            # Service dimension validation (unknown vs explicitly empty compatibility list; never accept generic source/ATT&CK alone)
            if spec.log_source.service:
                svc_norm = spec.log_source.service.lower().strip()
                if has_explicit_compatible_services:
                    svc_supported = svc_norm in supported_services
                    compat_detail = f"compatible_services {sorted(supported_services)}"
                else:
                    svc_supported = svc_norm in supported_log_sources
                    compat_detail = f"required_log_sources {sorted(supported_log_sources)} (compatible_services metadata UNKNOWN)"
                if not svc_supported:
                    c8_fails.append(
                        f"Unsupported log source service '{spec.log_source.service}': not grounded in {compat_detail}."
                    )
                    messages.append(c8_fails[-1])
                    needs_revision = True
                    has_log_source_support = False

            # Category dimension validation
            if spec.log_source.category:
                cat_norm = spec.log_source.category.lower().strip()
                cat_supported = (
                    cat_norm in supported_log_sources
                    or any(cat_norm == ls for ls in supported_log_sources)
                )
                if not cat_supported:
                    c8_fails.append(
                        f"Unsupported log source category '{spec.log_source.category}': not grounded in detection context {list(supported_log_sources)}."
                    )
                    messages.append(c8_fails[-1])
                    needs_revision = True
                    has_log_source_support = False
                elif spec.log_source.product:
                    prod_norm = spec.log_source.product.lower().strip()
                    if cat_norm == "registry_event" and prod_norm != "windows":
                        c8_fails.append(
                            f"Incompatible log source combination: category 'registry_event' is incompatible with product '{spec.log_source.product}'."
                        )
                        messages.append(c8_fails[-1])
                        needs_revision = True
                        has_log_source_support = False

            # Dataset dimension validation
            if spec.log_source.dataset:
                ds_norm = spec.log_source.dataset.lower().strip()
                if has_explicit_compatible_datasets:
                    ds_supported = ds_norm in supported_datasets
                    ds_detail = f"compatible datasets {sorted(supported_datasets)}"
                else:
                    ds_supported = ds_norm in supported_log_sources
                    ds_detail = f"required_log_sources {sorted(supported_log_sources)} (compatible_datasets metadata UNKNOWN)"
                if not ds_supported:
                    c8_fails.append(
                        f"Unsupported log source dataset '{spec.log_source.dataset}': not grounded in {ds_detail}."
                    )
                    messages.append(c8_fails[-1])
                    needs_revision = True
                    has_log_source_support = False

        criterion_traces["C8_LOGSOURCE_GROUNDING"].update({
            "status": "FAIL" if c8_fails else "PASS",
            "reason": "; ".join(c8_fails) if c8_fails else "Log source is grounded in authoritative context.",
            "evaluated_component_ids": ["spec.log_source"],
            "evaluated_evidence_ids": list(spec.log_source.source_evidence_ids),
        })

        # -------------------------------------------------------------
        # 9. Selection & Filter Claim Support (LLM-1.1)
        # -------------------------------------------------------------
        if not spec.selection_conditions:
            messages.append("Specification contains zero selection conditions.")
            needs_revision = True

        known_indicators = {
            ind.value.lower().strip(): ind for ind in context.ticket.security_indicators
        }

        source_context_values: Set[str] = set()
        for sc in context.ticket.source_context:
            if sc.value:
                source_context_values.add(sc.value.strip().lower())
            if sc.raw_value:
                source_context_values.add(sc.raw_value.strip().lower())

        security_indicator_values: Set[str] = set()
        for ind in context.ticket.security_indicators:
            if ind.value:
                security_indicator_values.add(ind.value.strip().lower())
            if ind.raw_value:
                security_indicator_values.add(ind.raw_value.strip().lower())

        c9_fails: List[str] = []
        c10_fails: List[str] = []

        for sel in spec.selection_conditions:
            # Operator / value semantic validation (LLM-1.2B.2)
            op_err = _validate_operator_value_semantics(sel.operator, sel.value, sel.selection_id)
            if op_err:
                messages.append(op_err)
                c9_fails.append(op_err)
                needs_revision = True

            if not sel.evidence_ids:
                messages.append(f"Selection condition '{sel.selection_id}' lacks supporting evidence citations.")
                c10_fails.append(f"Selection condition '{sel.selection_id}' lacks supporting evidence citations.")
                needs_revision = True
                g_info = evaluate_condition_evidence_grounding(
                    field=sel.field,
                    operator=sel.operator.value if hasattr(sel.operator, "value") else str(sel.operator),
                    value=sel.value,
                    cited_eids=[],
                    evidence_map=evidence_map,
                    allowed_fields_norm=allowed_fields_norm,
                    log_source_str=spec.log_source.category or spec.log_source.product or "process_creation",
                )
                field_decisions.append({
                    "field": sel.field,
                    "component_type": "selection_condition",
                    "condition_id": sel.selection_id,
                    "operator": sel.operator.value if hasattr(sel.operator, "value") else str(sel.operator),
                    "value": sel.value,
                    "log_source": spec.log_source.category or spec.log_source.product or "process_creation",
                    "decision": "REJECTED",
                    "reason": f"Selection condition '{sel.selection_id}' lacks supporting evidence citations.",
                    "evidence_ids": [],
                    "grounding_status": g_info["grounding_status"],
                    "grounding_reason": g_info["grounding_reason"],
                    "source_records": g_info["source_records"],
                    "telemetry_field_mapping": g_info["telemetry_field_mapping"],
                })
                continue

            sel_vals = [sel.value] if not isinstance(sel.value, list) else sel.value
            source_ctx_violation: Optional[str] = None
            ioc_claim_mismatch: Optional[str] = None

            # Source context malicious selector guard (LLM-1.2B.1 / LLM-1.2B.2)
            for sval in sel_vals:
                if isinstance(sval, (str, int, float, bool)):
                    sval_str = str(sval).lower().strip()
                    if sval_str in source_context_values:
                        if sval_str not in security_indicator_values:
                            source_ctx_violation = (
                                f"Source context misuse: selector '{sel.selection_id}' uses value '{sval}' "
                                f"which exists only as reporting source_context (URL/domain) and is not an actionable security indicator."
                            )
                            messages.append(source_ctx_violation)
                            c10_fails.append(source_ctx_violation)
                            needs_revision = True
                        else:
                            if not _has_actionable_indicator_evidence(sval_str, sel.evidence_ids, evidence_map):
                                source_ctx_violation = (
                                    f"Source context ambiguity: selector '{sel.selection_id}' uses value '{sval}' "
                                    f"present in source_context without matching actionable runtime indicator evidence citations (evidence_type='indicator')."
                                )
                                messages.append(source_ctx_violation)
                                c10_fails.append(source_ctx_violation)
                                needs_revision = True

            # IOC Selector claim check
            for sval in sel_vals:
                sval_str = str(sval).lower().strip()
                if sval_str in known_indicators:
                    for eid in sel.evidence_ids:
                        ev = evidence_map.get(eid)
                        if ev and ev.evidence_type == "indicator":
                            ev_val = (ev.normalized_value or ev.raw_value or "").lower().strip()
                            if ev_val and ev_val != sval_str:
                                ioc_claim_mismatch = (
                                    f"Claim mismatch: selector '{sel.selection_id}' with value '{sval}' "
                                    f"cites indicator evidence '{eid}' with mismatched value '{ev.normalized_value}'."
                                )
                                messages.append(ioc_claim_mismatch)
                                c10_fails.append(ioc_claim_mismatch)
                                needs_revision = True

            # Process / CommandLine selector claim check:
            # If selector is for process execution, cited evidence cannot be purely an unrelated network IP
            has_process_support = True
            if sel.field.lower() in ("commandline", "image", "parentimage", "processname"):
                has_process_support = False
                for eid in sel.evidence_ids:
                    ev = evidence_map.get(eid)
                    if ev:
                        ev_ctx = (ev.context or "").lower()
                        ev_type = ev.evidence_type.lower()
                        if ev_type in ("analytic", "behavior", "procedure") or any(
                            kw in ev_ctx for kw in ("process", "command", "powershell", "image", "exec", "script", "binary", "schtasks.exe")
                        ):
                            has_process_support = True
                        elif ev_type == "indicator":
                            if any(kw in ev_ctx for kw in ("c2", "ip", "dropper", "hosting", "traffic", "network")) and not any(
                                kw in ev_ctx for kw in ("process", "command", "powershell", "image", "exec")
                            ):
                                continue
                            else:
                                has_process_support = True
                if not has_process_support and sel.evidence_ids:
                    claim_err = (
                        f"Claim support mismatch: selector '{sel.selection_id}' for process field '{sel.field}' "
                        f"cites evidence {[eid for eid in sel.evidence_ids]} lacking process or command execution claim support."
                    )
                    messages.append(claim_err)
                    c10_fails.append(claim_err)
                    needs_revision = True

            g_info = evaluate_condition_evidence_grounding(
                field=sel.field,
                operator=sel.operator.value if hasattr(sel.operator, "value") else str(sel.operator),
                value=sel.value,
                cited_eids=list(sel.evidence_ids),
                evidence_map=evidence_map,
                allowed_fields_norm=allowed_fields_norm,
                log_source_str=spec.log_source.category or spec.log_source.product or "process_creation",
            )

            # Field decision tracking for selection condition
            is_sel_allowed = bool(allowed_fields_norm and sel.field.lower().strip() in allowed_fields_norm)
            unknown_sel_eids = set(sel.evidence_ids) - context_evidence_ids
            has_unknown_cites = bool(unknown_sel_eids)

            if (
                g_info["grounding_status"] == "UNSUPPORTED"
                and is_sel_allowed
                and not has_unknown_cites
                and has_process_support
                and not ioc_claim_mismatch
                and not source_ctx_violation
            ):
                unsupported_claim = (
                    f"Claim support mismatch: selector '{sel.selection_id}' ({sel.field}) cites unrelated evidence "
                    f"{list(sel.evidence_ids)}: {g_info['grounding_reason']}"
                )
                messages.append(unsupported_claim)
                c10_fails.append(unsupported_claim)
                needs_revision = True

            if not allowed_fields_norm:
                sel_decision = "REJECTED"
                sel_reason = f"No authoritative required_fields defined in detection_context to verify field '{sel.field}'."
            elif not is_sel_allowed:
                sel_decision = "REJECTED"
                sel_reason = f"Selection condition '{sel.selection_id}' references unknown telemetry field '{sel.field}'. Allowed fields: {list(authoritative_required_fields)}"
            elif not has_log_source_support:
                sel_decision = "REJECTED"
                sel_reason = f"Selection condition '{sel.selection_id}' uses log source '{spec.log_source.category or spec.log_source.product}' which lacks authoritative grounding in context."
            elif not sel.evidence_ids:
                sel_decision = "REJECTED"
                sel_reason = f"Selection condition '{sel.selection_id}' lacks supporting evidence citations."
            elif has_unknown_cites:
                sel_decision = "REJECTED"
                sel_reason = f"Selection condition '{sel.selection_id}' cites unknown evidence ID(s): {sorted(unknown_sel_eids)}"
            elif op_err:
                sel_decision = "REJECTED"
                sel_reason = f"Operator syntax/semantic error: {op_err}"
            elif sel.selection_id in contradicting_ids:
                sel_decision = "REJECTED"
                sel_reason = f"Contradictory detection condition involving '{sel.selection_id}'."
            elif source_ctx_violation:
                sel_decision = "REJECTED"
                sel_reason = source_ctx_violation
            elif ioc_claim_mismatch:
                sel_decision = "REJECTED"
                sel_reason = ioc_claim_mismatch
            elif not has_process_support or g_info["grounding_status"] == "UNSUPPORTED":
                sel_decision = "REJECTED"
                sel_reason = g_info["grounding_reason"] if g_info["grounding_status"] == "UNSUPPORTED" else (
                    f"Selection condition for process field '{sel.field}' lacks process or command execution claim support."
                )
            else:
                sel_decision = "ACCEPTED"
                sel_reason = f"Field '{sel.field}' validated against schema and supported by evidence {list(sel.evidence_ids)}"

            field_decisions.append({
                "field": sel.field,
                "component_type": "selection_condition",
                "condition_id": sel.selection_id,
                "operator": sel.operator.value if hasattr(sel.operator, "value") else str(sel.operator),
                "value": sel.value,
                "log_source": spec.log_source.category or spec.log_source.product or "process_creation",
                "decision": sel_decision,
                "reason": sel_reason,
                "evidence_ids": list(sel.evidence_ids),
                "grounding_status": g_info["grounding_status"],
                "grounding_reason": g_info["grounding_reason"],
                "source_records": g_info["source_records"],
                "telemetry_field_mapping": g_info["telemetry_field_mapping"],
                "per_evidence_support": g_info.get("per_evidence_support", {}),
            })

        for flt in spec.filters:
            # Operator / value semantic validation (LLM-1.2B.2)
            op_err = _validate_operator_value_semantics(flt.operator, flt.value, flt.filter_id)
            if op_err:
                messages.append(op_err)
                c9_fails.append(op_err)
                needs_revision = True

            if not flt.evidence_ids:
                messages.append(f"Exclusion filter '{flt.filter_id}' has no supporting evidence citations.")
                c10_fails.append(f"Exclusion filter '{flt.filter_id}' has no supporting evidence citations.")
                needs_revision = True

            # Source context exclusion filter guard (LLM-1.2B.1 / LLM-1.2B.2)
            flt_vals = [flt.value] if not isinstance(flt.value, list) else flt.value
            flt_source_ctx_violation: Optional[str] = None
            for fval in flt_vals:
                if isinstance(fval, (str, int, float, bool)):
                    fval_str = str(fval).lower().strip()
                    if fval_str in source_context_values:
                        if fval_str not in security_indicator_values:
                            flt_source_ctx_violation = (
                                f"Source context misuse: filter '{flt.filter_id}' uses value '{fval}' "
                                f"which exists only as reporting source_context (URL/domain) and is not an actionable security indicator."
                            )
                            messages.append(flt_source_ctx_violation)
                            c10_fails.append(flt_source_ctx_violation)
                            needs_revision = True
                        else:
                            if not _has_actionable_indicator_evidence(fval_str, flt.evidence_ids, evidence_map):
                                flt_source_ctx_violation = (
                                    f"Source context ambiguity: filter '{flt.filter_id}' uses value '{fval}' "
                                    f"present in source_context without matching actionable runtime indicator evidence citations (evidence_type='indicator')."
                                )
                                messages.append(flt_source_ctx_violation)
                                c10_fails.append(flt_source_ctx_violation)
                                needs_revision = True

            flt_g_info = evaluate_condition_evidence_grounding(
                field=flt.field,
                operator=flt.operator.value if hasattr(flt.operator, "value") else str(flt.operator),
                value=flt.value,
                cited_eids=list(flt.evidence_ids),
                evidence_map=evidence_map,
                allowed_fields_norm=allowed_fields_norm,
                log_source_str=spec.log_source.category or spec.log_source.product or "process_creation",
            )

            # Reject filters whose cited evidence does not support
            # the actual field/operator/value claim.
            if flt_g_info["grounding_status"] == "UNSUPPORTED":
                flt_claim_err = (
                    f"Claim support mismatch: filter '{flt.filter_id}' "
                    f"cites unrelated evidence {list(flt.evidence_ids)}: "
                    f"{flt_g_info['grounding_reason']}"
                )
                messages.append(flt_claim_err)
                c10_fails.append(flt_claim_err)
                needs_revision = True

            # Field decision tracking for filters
            is_flt_allowed = bool(allowed_fields_norm and flt.field.lower().strip() in allowed_fields_norm)
            unknown_flt_eids = set(flt.evidence_ids) - context_evidence_ids
            has_unknown_flt_cites = bool(unknown_flt_eids)

            if not allowed_fields_norm:
                flt_decision = "REJECTED"
                flt_reason = f"No authoritative required_fields defined in detection_context to verify filter field '{flt.field}'."
            elif not is_flt_allowed:
                flt_decision = "REJECTED"
                flt_reason = f"Filter references unknown telemetry field '{flt.field}'. Allowed fields: {list(authoritative_required_fields)}"
            elif not has_log_source_support:
                flt_decision = "REJECTED"
                flt_reason = f"Filter '{flt.filter_id}' uses log source '{spec.log_source.category or spec.log_source.product}' which lacks authoritative grounding in context."
            elif not flt.evidence_ids:
                flt_decision = "REJECTED"
                flt_reason = f"Filter '{flt.filter_id}' lacks supporting evidence citations."
            elif has_unknown_flt_cites:
                flt_decision = "REJECTED"
                flt_reason = f"Filter '{flt.filter_id}' cites unknown evidence ID(s): {sorted(unknown_flt_eids)}"
            elif op_err:
                flt_decision = "REJECTED"
                flt_reason = f"Operator syntax/semantic error: {op_err}"
            elif flt.filter_id in contradicting_ids:
                flt_decision = "REJECTED"
                flt_reason = f"Contradictory detection condition involving filter '{flt.filter_id}'."
            elif flt_source_ctx_violation:
                flt_decision = "REJECTED"
                flt_reason = flt_source_ctx_violation
            elif flt_g_info["grounding_status"] == "UNSUPPORTED":
                flt_decision = "REJECTED"
                flt_reason = flt_g_info["grounding_reason"]
            else:
                flt_decision = "ACCEPTED"
                flt_reason = f"Filter '{flt.field}' validated against schema and supported by evidence {list(flt.evidence_ids)}"

            field_decisions.append({
                "field": flt.field,
                "component_type": "filter",
                "condition_id": flt.filter_id,
                "operator": flt.operator.value if hasattr(flt.operator, "value") else str(flt.operator),
                "value": flt.value,
                "log_source": spec.log_source.category or spec.log_source.product or "process_creation",
                "decision": flt_decision,
                "reason": flt_reason,
                "evidence_ids": list(flt.evidence_ids),
                "grounding_status": flt_g_info["grounding_status"],
                "grounding_reason": flt_g_info["grounding_reason"],
                "source_records": flt_g_info["source_records"],
                "telemetry_field_mapping": flt_g_info["telemetry_field_mapping"],
                "per_evidence_support": flt_g_info.get("per_evidence_support", {}),
            })

        criterion_traces["C9_OPERATOR_VALUE_SEMANTICS"].update({
            "status": "FAIL" if c9_fails else "PASS",
            "reason": "; ".join(c9_fails) if c9_fails else "Operator and value types conform to semantic rules.",
            "evaluated_component_ids": all_component_ids,
            "evaluated_evidence_ids": [],
        })
        criterion_traces["C10_EVIDENCE_CONTENT_CLAIM_SUPPORT"].update({
            "status": "FAIL" if c10_fails else "PASS",
            "reason": "; ".join(c10_fails) if c10_fails else "Evidence claims and indicators directly support condition values.",
            "evaluated_component_ids": all_component_ids,
            "evaluated_evidence_ids": [eid for s in spec.selection_conditions for eid in s.evidence_ids] + [eid for f in spec.filters for eid in f.evidence_ids],
        })

        # -------------------------------------------------------------
        # 10. Final Status Determination & Applied Constraints Ledger
        # -------------------------------------------------------------
        if is_rejected:
            final_status = ValidationStatus.REJECTED
            # Fatal specification rejection: no field decisions should be presented as ACCEPTED
            for dec in field_decisions:
                if dec["decision"] == "ACCEPTED":
                    dec["decision"] = "REJECTED"
                    dec["reason"] = f"[SPECIFICATION_REJECTED] {dec['reason']}"
        elif needs_revision:
            final_status = ValidationStatus.NEEDS_REVISION
        else:
            final_status = ValidationStatus.VERIFIED

        # -------------------------------------------------------------
        # 11. Deterministic Grounding-Support Score (validated_confidence)
        # -------------------------------------------------------------
        total_sels = len(spec.selection_conditions)
        cited_sels = len([s for s in spec.selection_conditions if s.evidence_ids])
        tech_count = len(spec.attack_techniques)
        grounded_tech_count = len([t for t in spec.attack_techniques if t.attack_id.upper() in grounded_tech_ids])

        if final_status == ValidationStatus.REJECTED:
            validated_confidence = 0.0
            confidence_trace = {
                "formula_branch": "REJECTED",
                "selection_count": total_sels,
                "cited_selection_count": cited_sels,
                "technique_count": tech_count,
                "grounded_technique_count": grounded_tech_count,
                "no_technique_default": tech_count == 0,
                "log_source_support": has_log_source_support,
                "top_level_evidence_count": len(spec.evidence_ids),
                "sel_score": None,
                "sel_ratio": None,
                "tech_score": None,
                "log_score": None,
                "ev_score": None,
                "raw_score": None,
                "clamped_score": 0.0,
                "final_score": 0.0,
                "formula_version": "v1.2.0-deterministic",
            }
        elif final_status == ValidationStatus.NEEDS_REVISION:
            sel_ratio = cited_sels / max(1, total_sels)
            raw_s = 0.40 * sel_ratio
            validated_confidence = round(min(0.40, raw_s), 4)
            confidence_trace = {
                "formula_branch": "NEEDS_REVISION",
                "selection_count": total_sels,
                "cited_selection_count": cited_sels,
                "technique_count": tech_count,
                "grounded_technique_count": grounded_tech_count,
                "no_technique_default": tech_count == 0,
                "log_source_support": has_log_source_support,
                "top_level_evidence_count": len(spec.evidence_ids),
                "sel_score": float(round(sel_ratio, 4)),
                "sel_ratio": float(round(sel_ratio, 4)),
                "tech_score": None,
                "log_score": None,
                "ev_score": None,
                "raw_score": float(round(raw_s, 4)),
                "clamped_score": float(validated_confidence),
                "final_score": float(validated_confidence),
                "formula_version": "v1.2.0-deterministic",
            }
        else:
            # VERIFIED deterministic grounding-support calculation
            sel_score = cited_sels / max(1, total_sels)
            tech_score = 1.0 if tech_count == 0 else (grounded_tech_count / tech_count)
            log_score = 1.0 if has_log_source_support else 0.5
            ev_score = min(1.0, len(spec.evidence_ids) / 2.0)

            score = 0.40 * sel_score + 0.30 * tech_score + 0.20 * log_score + 0.10 * ev_score
            validated_confidence = round(max(0.70, min(1.0, score)), 4)
            confidence_trace = {
                "formula_branch": "VERIFIED",
                "selection_count": total_sels,
                "cited_selection_count": cited_sels,
                "technique_count": tech_count,
                "grounded_technique_count": grounded_tech_count,
                "no_technique_default": tech_count == 0,
                "log_source_support": has_log_source_support,
                "top_level_evidence_count": len(spec.evidence_ids),
                "sel_score": float(round(sel_score, 4)),
                "sel_ratio": float(round(sel_score, 4)),
                "tech_score": float(round(tech_score, 4)),
                "log_score": float(round(log_score, 4)),
                "ev_score": float(round(ev_score, 4)),
                "raw_score": float(round(score, 4)),
                "clamped_score": float(validated_confidence),
                "final_score": float(validated_confidence),
                "formula_version": "v1.2.0-deterministic",
            }

        self.last_applied_constraints = list(criterion_traces.values())
        self.last_validation_telemetry = {
            "criterion_traces": list(criterion_traces.values()),
            "confidence_trace": confidence_trace,
        }

        return final_status, messages, validated_confidence, field_decisions

    @classmethod
    def build_evidence_claim_attribution(
        cls,
        *,
        spec: DetectionSpecification,
        context: DetectionGenerationContext,
        validation_status: ValidationStatus,
        field_decisions: List[Dict[str, Any]],
        criterion_traces: Optional[List[Dict[str, Any]]] = None,
        evidence_origin_map: Optional[Dict[str, str]] = None,
        serialized_evidence_ids: Optional[Set[str]] = None,
        serialized_invocation_id: Optional[str] = None,
        expected_invocation_id: Optional[str] = None,
        provenance_requirements_satisfied: bool = False,
    ) -> Dict[str, Any]:
        """Compute evidence-level claim & verified specification contribution attribution (B0-F01, B0-F09, R1-03).

        Strictly fail-closed: DOES NOT alter C1-C10 pass/fail semantics or manufacture support.
        Promotes an evidence_id to verified specification contribution ONLY when ALL hold:
          1. Overall specification status is VERIFIED.
          2. Relevant component claim is ACCEPTED.
          3. serialized_evidence_ids is explicitly provided (not None) and contains evidence_id.
          4. expected_invocation_id is explicitly provided (non-blank string), and serialized_invocation_id is non-blank and matches expected_invocation_id.
          5. provenance_requirements_satisfied is explicitly True.
          6. Evidence origin is valid (FLAT_ONLY / KG_ONLY / DUAL_ORIGIN) without conflict.
          7. Existing validator evidence-level records establish SUPPORTS_CLAIM.
        Missing or contradictory metadata stays UNTRACEABLE, PROVENANCE_NOT_SATISFIED, or NOT_VERIFIABLE.
        """
        status_str = (
            validation_status.value
            if hasattr(validation_status, "value")
            else str(validation_status)
        ).upper()
        spec_verified = status_str == "VERIFIED"

        has_serialized_set = serialized_evidence_ids is not None
        expected_inv_present = isinstance(expected_invocation_id, str) and bool(expected_invocation_id.strip())
        inv_id_present = isinstance(serialized_invocation_id, str) and bool(serialized_invocation_id.strip())
        inv_id_matches = bool(
            expected_inv_present
            and inv_id_present
            and serialized_invocation_id.strip() == expected_invocation_id.strip()
        )
        provenance_ok = bool(provenance_requirements_satisfied is True)
        invocation_traceable = bool(has_serialized_set and inv_id_present and inv_id_matches)

        evidence_map = {e.evidence_id: e for e in context.evidence_items}
        origin_lookup: Dict[str, str] = {}
        origin_conflict_eids: Set[str] = set()
        all_origin_keys = set(evidence_map.keys()) | set((evidence_origin_map or {}).keys())
        for eid in all_origin_keys:
            ev_obj = evidence_map.get(eid)
            map_orig = _normalize_lineage_origin((evidence_origin_map or {}).get(eid))
            ctx_orig = _normalize_lineage_origin(getattr(ev_obj, "candidate_origin", None) if ev_obj else None)
            if map_orig != "UNKNOWN_ORIGIN" and ctx_orig != "UNKNOWN_ORIGIN" and map_orig != ctx_orig:
                origin_conflict_eids.add(eid)
                origin_lookup[eid] = "UNKNOWN_ORIGIN"
            elif map_orig != "UNKNOWN_ORIGIN":
                origin_lookup[eid] = map_orig
            else:
                origin_lookup[eid] = ctx_orig

        trace_by_id = {
            t.get("constraint_id"): t for t in (criterion_traces or []) if isinstance(t, dict)
        }
        c7_status = (trace_by_id.get("C7_ATTACK_STIX_AUTHORITY") or {}).get("status", "NOT_EXECUTED")
        c8_status = (trace_by_id.get("C8_LOGSOURCE_GROUNDING") or {}).get("status", "NOT_EXECUTED")

        claim_attributions: List[Dict[str, Any]] = []
        evidence_verdicts: Dict[str, Dict[str, Any]] = {}

        def _ensure_ev_entry(eid: str) -> Dict[str, Any]:
            if eid not in evidence_verdicts:
                evidence_verdicts[eid] = {
                    "evidence_id": eid,
                    "origin": origin_lookup.get(eid, "UNKNOWN_ORIGIN"),
                    "origin_conflict": eid in origin_conflict_eids,
                    "in_context": eid in evidence_map,
                    "serialized_in_invocation": (
                        (eid in serialized_evidence_ids) if serialized_evidence_ids is not None else False
                    ),
                    "invocation_traceable": invocation_traceable,
                    "cited_by_claims": [],
                    "claim_statuses": [],
                    "support_statuses": [],
                    "verified_specification_contribution": False,
                    "attribution_status": "NOT_VERIFIABLE",
                    "reason": "",
                }
            return evidence_verdicts[eid]

        def _is_origin_valid(eid: str) -> bool:
            return (
                eid not in origin_conflict_eids
                and origin_lookup.get(eid, "UNKNOWN_ORIGIN") in ("FLAT_ONLY", "KG_ONLY", "DUAL_ORIGIN")
            )

        # 1. Selection conditions and filters (exact field_decisions + per_evidence_support from C10)
        for dec in field_decisions:
            comp_type = dec.get("component_type")
            if comp_type not in ("selection_condition", "filter"):
                continue
            cid = dec.get("condition_id") or dec.get("field") or "unknown_condition"
            claim_decision = dec.get("decision", "REJECTED")
            claim_accepted = claim_decision == "ACCEPTED"
            cited = list(dec.get("evidence_ids") or [])
            per_ev = dec.get("per_evidence_support") or {}

            ev_details: List[Dict[str, Any]] = []
            for eid in cited:
                ev_entry = _ensure_ev_entry(eid)
                in_ctx = eid in evidence_map
                is_serialized = bool(has_serialized_set and (eid in serialized_evidence_ids))
                origin_ok = _is_origin_valid(eid)
                raw_supp = (per_ev.get(eid) or {}).get("evidence_support_status")

                if not has_serialized_set or not inv_id_present or not inv_id_matches:
                    supp_status = "UNTRACEABLE"
                    supp_reason = (
                        f"Missing or mismatched invocation/serialization provenance for '{eid}' "
                        f"(has_serialized_set={has_serialized_set}, inv_present={inv_id_present}, inv_matches={inv_id_matches})."
                    )
                elif not in_ctx or not is_serialized:
                    supp_status = "UNTRACEABLE"
                    supp_reason = (
                        f"Evidence '{eid}' missing from context bundle or serialized invocation."
                    )
                elif raw_supp == "SUPPORTS_CLAIM":
                    supp_status = "SUPPORTS_CLAIM"
                    supp_reason = (per_ev.get(eid) or {}).get("reason", "Validator evidence check passed.")
                elif raw_supp in ("UNRELATED_OR_NOT_SUPPORTING", "NOT_SUPPORTING_NEGATED"):
                    supp_status = raw_supp
                    supp_reason = (per_ev.get(eid) or {}).get("reason", "Evidence content did not support claim.")
                elif raw_supp == "UNTRACEABLE":
                    supp_status = "UNTRACEABLE"
                    supp_reason = (per_ev.get(eid) or {}).get("reason", "Evidence untraceable.")
                else:
                    supp_status = "NOT_VERIFIABLE"
                    supp_reason = "Validator did not produce per-evidence support status for this citation."

                promoted = bool(
                    spec_verified
                    and claim_accepted
                    and provenance_ok
                    and invocation_traceable
                    and in_ctx
                    and is_serialized
                    and origin_ok
                    and supp_status == "SUPPORTS_CLAIM"
                )
                ev_details.append({
                    "evidence_id": eid,
                    "origin": origin_lookup.get(eid, "UNKNOWN_ORIGIN"),
                    "support_status": supp_status,
                    "promoted_to_verified": promoted,
                    "reason": supp_reason,
                })
                ev_entry["cited_by_claims"].append(f"{comp_type}:{cid}")
                ev_entry["claim_statuses"].append(claim_decision)
                ev_entry["support_statuses"].append(supp_status)
                if promoted:
                    ev_entry["verified_specification_contribution"] = True
                    ev_entry["attribution_status"] = "VERIFIED"
                    ev_entry["reason"] = f"Supported ACCEPTED {comp_type} '{cid}' under VERIFIED spec."

            claim_attributions.append({
                "component_type": comp_type,
                "component_id": cid,
                "decision": claim_decision,
                "grounding_status": dec.get("grounding_status", "NOT_RECORDED"),
                "cited_evidence_ids": cited,
                "evidence_details": ev_details,
                "reason": dec.get("reason", ""),
            })

        # 2. ATT&CK techniques (bounded strictly to existing C7 evidence checks)
        for tech in spec.attack_techniques:
            tech_upper = tech.attack_id.upper().strip()
            cited = list(tech.evidence_ids or [])
            claim_accepted = (c7_status == "PASS") and (status_str != "REJECTED")
            if not cited:
                claim_attributions.append({
                    "component_type": "attack_technique",
                    "component_id": tech_upper,
                    "decision": "ACCEPTED" if claim_accepted else "REJECTED",
                    "grounding_status": "UNTRACEABLE",
                    "cited_evidence_ids": [],
                    "evidence_details": [],
                    "reason": "Technique cites zero evidence IDs.",
                })
                continue

            ev_details = []
            for eid in cited:
                ev_entry = _ensure_ev_entry(eid)
                in_ctx = eid in evidence_map
                is_serialized = bool(has_serialized_set and (eid in serialized_evidence_ids))
                origin_ok = _is_origin_valid(eid)
                ev_obj = evidence_map.get(eid)
                if not has_serialized_set or not inv_id_present or not inv_id_matches:
                    supp_status = "UNTRACEABLE"
                    supp_reason = f"Missing or mismatched invocation/serialization provenance for '{eid}'."
                elif not in_ctx or not is_serialized or ev_obj is None:
                    supp_status = "UNTRACEABLE"
                    supp_reason = f"Evidence '{eid}' not traceable to context or serialized invocation."
                else:
                    prov_sum = getattr(ev_obj, "provenance_summary", {}) or {}
                    ev_attack_id = prov_sum.get("attack_id") if isinstance(prov_sum, dict) else None
                    if not ev_attack_id and getattr(ev_obj, "normalized_value", None):
                        nv = str(ev_obj.normalized_value).strip().upper()
                        if ATTACK_ID_PATTERN.match(nv):
                            ev_attack_id = nv
                    if ev_attack_id and ev_attack_id.upper() == tech_upper and claim_accepted:
                        supp_status = "SUPPORTS_CLAIM"
                        supp_reason = f"Evidence '{eid}' carries matching ATT&CK ID '{tech_upper}' verified in C7."
                    elif ev_attack_id and ev_attack_id.upper() != tech_upper:
                        supp_status = "UNRELATED_OR_NOT_SUPPORTING"
                        supp_reason = f"Evidence '{eid}' supports '{ev_attack_id}', not '{tech_upper}'."
                    elif str(getattr(ev_obj, "evidence_type", "")).lower() == "indicator":
                        supp_status = "UNRELATED_OR_NOT_SUPPORTING"
                        supp_reason = f"Indicator '{eid}' lacks ATT&CK technique metadata."
                    else:
                        supp_status = "NOT_VERIFIABLE"
                        supp_reason = (
                            f"Existing C7 checks did not reject '{eid}', but lack explicit technique-ID provenance binding to '{tech_upper}'."
                        )

                promoted = bool(
                    spec_verified
                    and claim_accepted
                    and provenance_ok
                    and invocation_traceable
                    and in_ctx
                    and is_serialized
                    and origin_ok
                    and supp_status == "SUPPORTS_CLAIM"
                )
                ev_details.append({
                    "evidence_id": eid,
                    "origin": origin_lookup.get(eid, "UNKNOWN_ORIGIN"),
                    "support_status": supp_status,
                    "promoted_to_verified": promoted,
                    "reason": supp_reason,
                })
                ev_entry["cited_by_claims"].append(f"attack_technique:{tech_upper}")
                ev_entry["claim_statuses"].append("ACCEPTED" if claim_accepted else "REJECTED")
                ev_entry["support_statuses"].append(supp_status)
                if promoted:
                    ev_entry["verified_specification_contribution"] = True
                    ev_entry["attribution_status"] = "VERIFIED"
                    ev_entry["reason"] = f"Verified technique '{tech_upper}' evidence support in C7."

            claim_attributions.append({
                "component_type": "attack_technique",
                "component_id": tech_upper,
                "decision": "ACCEPTED" if claim_accepted else "REJECTED",
                "grounding_status": "SUPPORTED" if c7_status == "PASS" else "UNSUPPORTED",
                "cited_evidence_ids": cited,
                "evidence_details": ev_details,
                "reason": (trace_by_id.get("C7_ATTACK_STIX_AUTHORITY") or {}).get("reason", ""),
            })

        # 3. Log source (C8 validates context support, NOT individual source_evidence_ids semantic claim proofs)
        ls_cited = list(spec.log_source.source_evidence_ids or [])
        ls_accepted = (c8_status == "PASS") and (status_str != "REJECTED")
        ls_ev_details: List[Dict[str, Any]] = []
        for eid in ls_cited:
            ev_entry = _ensure_ev_entry(eid)
            in_ctx = eid in evidence_map
            is_serialized = bool(has_serialized_set and (eid in serialized_evidence_ids))
            if not has_serialized_set or not inv_id_present or not inv_id_matches:
                supp_status = "UNTRACEABLE"
                supp_reason = f"Missing or mismatched invocation/serialization provenance for LogSource evidence '{eid}'."
            elif not in_ctx or not is_serialized:
                supp_status = "UNTRACEABLE"
                supp_reason = f"LogSource evidence '{eid}' not traceable to context or serialized invocation."
            else:
                supp_status = "NOT_VERIFIABLE"
                supp_reason = "Existing C8 log_source check validates context log sources globally rather than individual source_evidence_ids."
            ls_ev_details.append({
                "evidence_id": eid,
                "origin": origin_lookup.get(eid, "UNKNOWN_ORIGIN"),
                "support_status": supp_status,
                "promoted_to_verified": False,
                "reason": supp_reason,
            })
            ev_entry["cited_by_claims"].append("log_source")
            ev_entry["claim_statuses"].append("ACCEPTED" if ls_accepted else "REJECTED")
            ev_entry["support_statuses"].append(supp_status)

        claim_attributions.append({
            "component_type": "log_source",
            "component_id": "log_source",
            "decision": "ACCEPTED" if ls_accepted else "REJECTED",
            "grounding_status": "SUPPORTED" if c8_status == "PASS" else "UNSUPPORTED",
            "cited_evidence_ids": ls_cited,
            "evidence_details": ls_ev_details,
            "reason": (trace_by_id.get("C8_LOGSOURCE_GROUNDING") or {}).get("reason", ""),
        })

        # Finalize non-promoted evidence statuses strictly fail-closed
        verified_by_origin: Dict[str, List[str]] = {
            "FLAT_ONLY": [],
            "KG_ONLY": [],
            "DUAL_ORIGIN": [],
            "UNKNOWN_ORIGIN": [],
        }
        unpromoted_reasons: Dict[str, str] = {}
        for eid, ev_entry in evidence_verdicts.items():
            if ev_entry["verified_specification_contribution"]:
                verified_by_origin[ev_entry["origin"]].append(eid)
                continue
            if not invocation_traceable or (
                "UNTRACEABLE" in ev_entry["support_statuses"]
                and not any(s == "SUPPORTS_CLAIM" for s in ev_entry["support_statuses"])
            ):
                ev_entry["attribution_status"] = "UNTRACEABLE"
                ev_entry["reason"] = "Cited evidence ID is unknown, unserialized, or lacks matching invocation provenance."
            elif any(s in ("UNRELATED_OR_NOT_SUPPORTING", "NOT_SUPPORTING_NEGATED") for s in ev_entry["support_statuses"]) and not any(
                s == "SUPPORTS_CLAIM" for s in ev_entry["support_statuses"]
            ):
                ev_entry["attribution_status"] = "NOT_SUPPORTING"
                ev_entry["reason"] = "Existing validator checks established this evidence does not support its cited claim."
            elif not spec_verified:
                ev_entry["attribution_status"] = "SPEC_NOT_VERIFIED"
                ev_entry["reason"] = f"Overall specification validation status is '{status_str}', not VERIFIED."
            elif not provenance_ok:
                ev_entry["attribution_status"] = "PROVENANCE_NOT_SATISFIED"
                ev_entry["reason"] = "Prompt serialization or invocation provenance requirements were not satisfied."
            elif not _is_origin_valid(eid):
                ev_entry["attribution_status"] = "NOT_VERIFIABLE"
                ev_entry["reason"] = (
                    f"Conflicting or unknown evidence origin for '{eid}' (fail closed)."
                )
            else:
                ev_entry["attribution_status"] = "NOT_VERIFIABLE"
                ev_entry["reason"] = "Existing validator semantics did not establish verified claim support for this evidence."
            unpromoted_reasons[eid] = ev_entry["attribution_status"]

        accepted_claims_by_origin = {"FLAT_ONLY": 0, "KG_ONLY": 0, "DUAL_ORIGIN": 0, "UNKNOWN_ORIGIN": 0}
        rejected_claims_by_origin = {"FLAT_ONLY": 0, "KG_ONLY": 0, "DUAL_ORIGIN": 0, "UNKNOWN_ORIGIN": 0}
        for ca in claim_attributions:
            origins_seen = {
                origin_lookup.get(eid, "UNKNOWN_ORIGIN") for eid in (ca.get("cited_evidence_ids") or [])
            }
            bucket = accepted_claims_by_origin if ca["decision"] == "ACCEPTED" else rejected_claims_by_origin
            for o in origins_seen:
                bucket[o] = bucket.get(o, 0) + 1

        return {
            "spec_validation_status": status_str,
            "serialized_invocation_id": serialized_invocation_id,
            "provenance_requirements_satisfied": provenance_requirements_satisfied,
            "claim_attributions": claim_attributions,
            "evidence_verdicts": evidence_verdicts,
            "verified_evidence_ids": sorted(
                eid for eid, v in evidence_verdicts.items() if v["verified_specification_contribution"]
            ),
            "verified_evidence_ids_by_origin": {
                k: sorted(v) for k, v in verified_by_origin.items()
            },
            "unpromoted_evidence_statuses": unpromoted_reasons,
            "accepted_claims_count": sum(1 for ca in claim_attributions if ca["decision"] == "ACCEPTED"),
            "rejected_claims_count": sum(1 for ca in claim_attributions if ca["decision"] != "ACCEPTED"),
            "accepted_claims_citing_origin_counts": accepted_claims_by_origin,
            "rejected_claims_citing_origin_counts": rejected_claims_by_origin,
            # Separate graph-triple verification status (B0-F09): DetectionSpecification has no triple citation field
            "graph_triple_verification_status": "NOT_APPLICABLE",
            "graph_triple_verification_reason": (
                "DetectionSpecification schema cites evidence_ids rather than graph triples; "
                "triple-level verification is NOT_APPLICABLE without manufacturing synthetic schema citations."
            ),
        }


def _normalize_lineage_origin(raw_origin: Any) -> str:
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
