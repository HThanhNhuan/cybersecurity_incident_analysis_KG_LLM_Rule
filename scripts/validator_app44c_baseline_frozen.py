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
        ev_type = (getattr(ev, "evidence_type", None) or "").lower().strip()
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
        # Clearly defined boolean presence semantic: boolean True/False or string "true"/"false"/"1"/"0" or int 1/0
        is_valid_bool = (
            isinstance(value, bool)
            or (isinstance(value, int) and value in (0, 1))
            or (isinstance(value, str) and value.lower().strip() in ("true", "false", "1", "0"))
        )
        if not is_valid_bool:
            return (
                f"Criterion '{criterion_id}' with operator 'exists' requires a boolean presence indicator "
                f"(True, False, 'true', 'false', 1, 0), got: {value!r}."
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

    for eid in cited_eids:
        ev = evidence_map[eid]
        ev_source = getattr(ev, "source", None) or (ev.get("source") if isinstance(ev, dict) else "unknown")
        ev_type = (getattr(ev, "evidence_type", None) or (ev.get("evidence_type") if isinstance(ev, dict) else "") or "").lower().strip()
        ev_origin = getattr(ev, "candidate_origin", None) or (ev.get("candidate_origin") if isinstance(ev, dict) else "UNKNOWN")
        ev_norm = getattr(ev, "normalized_value", None) or (ev.get("normalized_value") if isinstance(ev, dict) else None)
        ev_raw = getattr(ev, "raw_value", None) or (ev.get("raw_value") if isinstance(ev, dict) else None)
        ev_ctx = getattr(ev, "context", None) or (ev.get("context") if isinstance(ev, dict) else None)

        combined_text = f"{ev_norm or ''} {ev_raw or ''} {ev_ctx or ''}".lower()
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
                unrelated_reasons.append(
                    f"Evidence '{eid}' ({ev_type}) content does not support process/command predicate '{field} {operator} {value}'."
                )
            else:
                any_content_support = True
        elif field_lower in ("destinationip", "sourceip", "destinationhostname", "destinationport"):
            has_net_kw = any(
                kw in combined_text
                for kw in ("ip", "network", "c2", "traffic", "connection", "http", "https", "port", "beacon", "outbound", "domain")
            )
            if ev_type == "indicator" and ev_norm and ev_norm.lower().strip() != val_str and not token_hit:
                unrelated_reasons.append(
                    f"Indicator evidence '{eid}' has value '{ev_norm}' which conflicts with selector value '{value}'."
                )
            elif not has_net_kw and not token_hit:
                unrelated_reasons.append(
                    f"Evidence '{eid}' lacks network/IP context supporting '{field} {operator} {value}'."
                )
            else:
                any_content_support = True
        else:
            if token_hit or ev_type in ("analytic", "behavior", "procedure", "technique"):
                any_content_support = True
            else:
                unrelated_reasons.append(
                    f"Evidence '{eid}' does not contain supporting content for '{field} {operator} {value}'."
                )

    if not in_schema:
        return {
            "grounding_status": "UNSUPPORTED",
            "grounding_reason": f"Field '{field}' is not in authoritative telemetry schema.",
            "source_records": source_records,
            "telemetry_field_mapping": telemetry_mapping,
        }

    if not any_content_support:
        return {
            "grounding_status": "UNSUPPORTED",
            "grounding_reason": "; ".join(unrelated_reasons) if unrelated_reasons else f"Cited evidence {cited_eids} does not support predicate.",
            "source_records": source_records,
            "telemetry_field_mapping": telemetry_mapping,
        }

    return {
        "grounding_status": "SUPPORTED",
        "grounding_reason": f"Supported by cited evidence {cited_eids} and mapped to schema field '{field}'.",
        "source_records": source_records,
        "telemetry_field_mapping": telemetry_mapping,
    }


class DetectionSpecValidator:
    """Deterministically validates evidence citations, ATT&CK grounding, telemetry support, identity binding, and anti-leakage."""

    def __init__(self) -> None:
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

        # -------------------------------------------------------------
        # 1. Anti-Leakage & Forbidden Evaluation Metadata Check
        # -------------------------------------------------------------
        spec_dict = spec.model_dump()
        serialized_str = str(spec_dict).lower()
        for forbidden_k in FORBIDDEN_EVALUATION_KEYS:
            if forbidden_k in serialized_str:
                messages.append(f"Forbidden evaluation metadata '{forbidden_k}' detected in DetectionSpecification.")
                is_rejected = True

        # -------------------------------------------------------------
        # 2. Output Identity Binding (LLM-1.1)
        # -------------------------------------------------------------
        if spec.ticket_id != context.ticket.ticket_id:
            messages.append(
                f"Ticket identity mismatch: specification ticket_id '{spec.ticket_id}' "
                f"does not match context ticket_id '{context.ticket.ticket_id}'."
            )
            is_rejected = True

        expected_bundle_id = context.evidence_bundle_summary.get("bundle_id")
        if expected_bundle_id and spec.evidence_bundle_id != expected_bundle_id:
            messages.append(
                f"Evidence bundle identity mismatch: specification evidence_bundle_id '{spec.evidence_bundle_id}' "
                f"does not match context evidence_bundle_id '{expected_bundle_id}'."
            )
            is_rejected = True

        # -------------------------------------------------------------
        # 3. Evidence ID Integrity (Referential Validity)
        # -------------------------------------------------------------
        evidence_map: Dict[str, Any] = {ev.evidence_id: ev for ev in context.evidence_items}
        context_evidence_ids: Set[str] = set(evidence_map.keys())

        # Collect all evidence IDs cited across the specification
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
            messages.append(
                f"Top-level evidence_ids inconsistency: does not match union of constituent citations ({'; '.join(diff_parts)})."
            )
            needs_revision = True

        # -------------------------------------------------------------
        # 5. Required Field & Telemetry Grounding (LLM-1.1)
        # -------------------------------------------------------------
        authoritative_required_fields = context.detection_context.get("required_fields", [])
        allowed_fields_norm: Set[str] = {
            f.lower().strip() for f in authoritative_required_fields if isinstance(f, str)
        }

        if not allowed_fields_norm:
            if spec.required_fields or spec.selection_conditions or spec.filters:
                messages.append(
                    "No authoritative required_fields defined in detection_context; ungrounded telemetry fields cannot be verified."
                )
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
                    messages.append(
                        f"Required field '{rf}' is not grounded in authoritative context required_fields: {list(authoritative_required_fields)}."
                    )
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
                    messages.append(
                        f"Selection condition '{sel.selection_id}' references unknown telemetry field '{sel.field}'. Allowed fields: {list(authoritative_required_fields)}."
                    )
                    needs_revision = True

            for flt in spec.filters:
                if flt.field.lower().strip() not in allowed_fields_norm:
                    messages.append(
                        f"Filter condition '{flt.filter_id}' references unknown telemetry field '{flt.field}'. Allowed fields: {list(authoritative_required_fields)}."
                    )
                    needs_revision = True

        # -------------------------------------------------------------
        # 6. Condition Referential Integrity & Identifier Uniqueness (LLM-1.1)
        # -------------------------------------------------------------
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
            messages.append(f"Duplicate condition identifier(s) detected: {sorted(duplicates)}.")
            needs_revision = True

        for cid in all_declared_ids:
            if not IDENTIFIER_PATTERN.match(cid):
                messages.append(
                    f"Invalid condition identifier '{cid}': must match pattern '^[a-zA-Z0-9_]+$'."
                )
                needs_revision = True

        cond_str = (spec.condition or "").strip()
        if not cond_str or cond_str.lower() == "none":
            if spec.selection_conditions:
                messages.append("Condition expression is empty or 'none' despite presence of selection conditions.")
                needs_revision = True
        else:
            tokens = re.findall(r"[A-Za-z0-9_*]+", cond_str)
            KNOWN_KEYWORDS = {
                "and", "or", "not", "all", "any", "of", "them", "selection",
                "filter", "filters", "selections", "1", "2", "3", "4", "5", "true", "false", "in"
            }
            for tok in tokens:
                if tok.lower() in KNOWN_KEYWORDS or tok.isdigit():
                    continue
                if tok.endswith("*"):
                    prefix = tok[:-1]
                    if not any(cid.startswith(prefix) for cid in all_declared_set):
                        messages.append(f"Condition expression references unmatched wildcard pattern '{tok}'.")
                        needs_revision = True
                elif tok not in all_declared_set:
                    messages.append(
                        f"Condition expression references unknown identifier '{tok}'. Declared IDs: {sorted(all_declared_set)}."
                    )
                    needs_revision = True

        # 6b. Contradictory Detection Conditions Check (APP-4.4C Task C7)
        contradiction_msgs, contradicting_ids = _detect_contradictory_conditions(spec)
        if contradiction_msgs:
            messages.extend(contradiction_msgs)
            needs_revision = True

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

        for tech in spec.attack_techniques:
            # Check format
            if not ATTACK_ID_PATTERN.match(tech.attack_id):
                messages.append(f"Malformed ATT&CK technique ID '{tech.attack_id}': violates pattern ^T\\d{{4}}(?:\\.\\d{{3}})?$.")
                is_rejected = True
                continue

            tech_upper = tech.attack_id.upper().strip()
            if tech_upper not in grounded_tech_ids:
                messages.append(
                    f"Unsupported ATT&CK technique ID '{tech.attack_id}': not grounded in ticket or evidence bundle."
                )
                needs_revision = True

            # Authority check: legacy ID (e.g. T1086) vs authoritative (T1059.001)
            if tech_upper == "T1086" and "T1059.001" in grounded_tech_ids:
                messages.append(
                    "Deprecated legacy technique ID 'T1086' cited: MITRE ATT&CK Enterprise STIX 2.1 authoritative grounding requires 'T1059.001'."
                )
                needs_revision = True

            auth = attack_authority.get(tech_upper)
            if auth:
                auth_name = auth.get("technique_name")
                if auth_name:
                    norm_spec_name = tech.technique_name.strip().lower()
                    norm_auth_name = auth_name.strip().lower()
                    if norm_spec_name != norm_auth_name and norm_auth_name not in norm_spec_name and norm_spec_name not in norm_auth_name:
                        messages.append(
                            f"Authoritative ATT&CK name mismatch for '{tech.attack_id}': "
                            f"specification has '{tech.technique_name}', authoritative name is '{auth_name}'."
                        )
                        needs_revision = True

                if "is_subtechnique" in auth:
                    if tech.subtechnique != auth["is_subtechnique"]:
                        messages.append(
                            f"Subtechnique flag mismatch for '{tech.attack_id}': "
                            f"spec has subtechnique={tech.subtechnique}, authoritative is {auth['is_subtechnique']}."
                        )
                        needs_revision = True

                if auth.get("parent_technique_id"):
                    exp_parent = auth["parent_technique_id"].upper().strip()
                    spec_parent = (tech.parent_technique_id or "").upper().strip()
                    if spec_parent != exp_parent:
                        messages.append(
                            f"Parent technique mismatch for '{tech.attack_id}': "
                            f"spec has parent '{tech.parent_technique_id}', authoritative is '{auth['parent_technique_id']}'."
                        )
                        needs_revision = True

                if auth.get("revoked", False) and not tech.revoked:
                    messages.append(
                        f"Technique '{tech.attack_id}' is marked revoked in MITRE ATT&CK STIX 2.1; specification must preserve revoked status."
                    )
                    needs_revision = True

                if auth.get("deprecated", False) and not tech.deprecated:
                    messages.append(
                        f"Technique '{tech.attack_id}' is marked deprecated in MITRE ATT&CK STIX 2.1; specification must preserve deprecated status."
                    )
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
                        messages.append(
                            f"Claim mismatch: technique '{tech.attack_id}' cites evidence '{eid}' "
                            f"which supports different technique '{ev_attack_id}' (not claim-supporting)."
                        )
                        needs_revision = True
                    elif ev.evidence_type == "indicator" and not ev_attack_id:
                        messages.append(
                            f"Claim support gap: technique '{tech.attack_id}' cites evidence '{eid}' "
                            f"which is an indicator observation without ATT&CK technique metadata."
                        )
                        needs_revision = True

        # -------------------------------------------------------------
        # 8. Log Source Grounding & Telemetry Anti-Hallucination (LLM-1.1)
        # -------------------------------------------------------------
        if not spec.log_source.has_identifying_field():
            messages.append("Log source missing identifying telemetry fields (category, product, service, or dataset).")
            needs_revision = True

        supported_log_sources: Set[str] = {
            ls.lower().strip() for ls in context.detection_context.get("required_log_sources", []) if isinstance(ls, str)
        }
        supported_platforms: Set[str] = {
            p.lower().strip() for p in context.detection_context.get("platforms", []) if isinstance(p, str)
        }
        supported_datasets: Set[str] = {
            d.lower().strip() for d in context.detection_context.get("datasets", []) if isinstance(d, str)
        }

        # Absence of authoritative log-source context MUST prevent VERIFIED status
        if not supported_log_sources and not supported_platforms and not supported_datasets:
            messages.append("Absence of authoritative log-source context in evidence bundle prevents verification of log source.")
            needs_revision = True
            has_log_source_support = False
        else:
            has_log_source_support = True

            # Product dimension validation
            if spec.log_source.product:
                prod_norm = spec.log_source.product.lower().strip()
                if supported_platforms and prod_norm not in supported_platforms and not any(prod_norm in s for s in supported_platforms):
                    if not any(prod_norm in ls for ls in supported_log_sources):
                        messages.append(
                            f"Hallucinated log source: product '{spec.log_source.product}' is not supported by detection context platforms {list(supported_platforms)}."
                        )
                        is_rejected = True
                        has_log_source_support = False

            # Service dimension validation
            if spec.log_source.service:
                svc_norm = spec.log_source.service.lower().strip()
                svc_supported = any(svc_norm in ls for ls in supported_log_sources) or any(
                    svc_norm in ev.source.lower() for ev in context.evidence_items
                )
                if not svc_supported:
                    messages.append(
                        f"Unsupported log source service '{spec.log_source.service}': not grounded in required_log_sources {list(supported_log_sources)}."
                    )
                    needs_revision = True
                    has_log_source_support = False

            # Category dimension validation
            if spec.log_source.category:
                cat_norm = spec.log_source.category.lower().strip()
                cat_supported = any(cat_norm in ls for ls in supported_log_sources) or any(
                    cat_norm in (ev.evidence_type or "").lower() for ev in context.evidence_items
                )
                if not cat_supported:
                    messages.append(
                        f"Unsupported log source category '{spec.log_source.category}': not grounded in detection context {list(supported_log_sources)}."
                    )
                    needs_revision = True
                    has_log_source_support = False

            # Dataset dimension validation
            if spec.log_source.dataset:
                ds_norm = spec.log_source.dataset.lower().strip()
                ds_supported = ds_norm in supported_datasets or any(ds_norm in ls for ls in supported_log_sources)
                if not ds_supported:
                    messages.append(
                        f"Unsupported log source dataset '{spec.log_source.dataset}': not grounded in supported datasets {list(supported_datasets)}."
                    )
                    needs_revision = True
                    has_log_source_support = False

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

        for sel in spec.selection_conditions:
            # Operator / value semantic validation (LLM-1.2B.2)
            op_err = _validate_operator_value_semantics(sel.operator, sel.value, sel.selection_id)
            if op_err:
                messages.append(op_err)
                needs_revision = True

            if not sel.evidence_ids:
                messages.append(f"Selection condition '{sel.selection_id}' lacks supporting evidence citations.")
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
                            needs_revision = True
                        else:
                            if not _has_actionable_indicator_evidence(sval_str, sel.evidence_ids, evidence_map):
                                source_ctx_violation = (
                                    f"Source context ambiguity: selector '{sel.selection_id}' uses value '{sval}' "
                                    f"present in source_context without matching actionable runtime indicator evidence citations (evidence_type='indicator')."
                                )
                                messages.append(source_ctx_violation)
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
                            kw in ev_ctx for kw in ("process", "command", "powershell", "image", "exec", "script", "binary")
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
                    messages.append(
                        f"Claim support mismatch: selector '{sel.selection_id}' for process field '{sel.field}' "
                        f"cites evidence {[eid for eid in sel.evidence_ids]} lacking process or command execution claim support."
                    )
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
                messages.append(
                    f"Claim support mismatch: selector '{sel.selection_id}' ({sel.field}) cites unrelated evidence "
                    f"{list(sel.evidence_ids)}: {g_info['grounding_reason']}"
                )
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
            })

        for flt in spec.filters:
            # Operator / value semantic validation (LLM-1.2B.2)
            op_err = _validate_operator_value_semantics(flt.operator, flt.value, flt.filter_id)
            if op_err:
                messages.append(op_err)
                needs_revision = True

            if not flt.evidence_ids:
                messages.append(f"Exclusion filter '{flt.filter_id}' has no supporting evidence citations.")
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
                            needs_revision = True
                        else:
                            if not _has_actionable_indicator_evidence(fval_str, flt.evidence_ids, evidence_map):
                                flt_source_ctx_violation = (
                                    f"Source context ambiguity: filter '{flt.filter_id}' uses value '{fval}' "
                                    f"present in source_context without matching actionable runtime indicator evidence citations (evidence_type='indicator')."
                                )
                                messages.append(flt_source_ctx_violation)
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

        self.last_applied_constraints = [
            {
                "constraint_id": "C1_ANTI_LEAKAGE",
                "name": "Anti-Leakage & Forbidden Metadata Gate",
                "status": "FAIL" if any("Forbidden evaluation metadata" in m for m in messages) else "PASS",
            },
            {
                "constraint_id": "C2_IDENTITY_BINDING",
                "name": "Ticket & Evidence Bundle Identity Binding",
                "status": "FAIL" if any("identity mismatch" in m.lower() for m in messages) else "PASS",
            },
            {
                "constraint_id": "C3_EVIDENCE_ID_REFERENTIAL",
                "name": "Evidence ID Referential Integrity",
                "status": "FAIL" if bool(unknown_eids) else "PASS",
            },
            {
                "constraint_id": "C4_EVIDENCE_SET_UNION_INVARIANT",
                "name": "Top-Level vs Component Evidence Set-Union Invariant",
                "status": "FAIL" if top_level_eids != constituent_eids else "PASS",
            },
            {
                "constraint_id": "C5_TELEMETRY_FIELD_WHITELIST",
                "name": "Authoritative Telemetry Field Whitelist",
                "status": "FAIL" if any("unknown telemetry field" in m.lower() or "not grounded in authoritative context required_fields" in m.lower() or "no authoritative required_fields" in m.lower() for m in messages) else "PASS",
            },
            {
                "constraint_id": "C6_CONDITION_SYNTAX_AND_NON_CONTRADICTION",
                "name": "Condition Expression Syntax & Non-Contradiction Gate",
                "status": "FAIL" if (bool(contradiction_msgs) or any("condition expression" in m.lower() or "condition identifier" in m.lower() for m in messages)) else "PASS",
            },
            {
                "constraint_id": "C7_ATTACK_STIX_AUTHORITY",
                "name": "MITRE ATT&CK STIX 2.1 Grounding & Authority",
                "status": "FAIL" if any("att&ck" in m.lower() or "technique" in m.lower() for m in messages) else "PASS",
            },
            {
                "constraint_id": "C8_LOGSOURCE_GROUNDING",
                "name": "LogSource Category/Product/Service Grounding",
                "status": "FAIL" if not has_log_source_support else "PASS",
            },
            {
                "constraint_id": "C9_OPERATOR_VALUE_SEMANTICS",
                "name": "Operator & Value Type/Wildcard Semantics",
                "status": "FAIL" if any("with operator" in m.lower() for m in messages) else "PASS",
            },
            {
                "constraint_id": "C10_EVIDENCE_CONTENT_CLAIM_SUPPORT",
                "name": "Field-Level Evidence Content & Indicator Claim Support",
                "status": "FAIL" if any("claim mismatch" in m.lower() or "claim support" in m.lower() or "lacks supporting evidence citations" in m.lower() or "source context" in m.lower() for m in messages) else "PASS",
            },
        ]

        # -------------------------------------------------------------
        # 11. Deterministic Grounding-Support Score (validated_confidence)
        # -------------------------------------------------------------
        if final_status == ValidationStatus.REJECTED:
            validated_confidence = 0.0
        elif final_status == ValidationStatus.NEEDS_REVISION:
            total_sels = len(spec.selection_conditions)
            sel_ratio = (
                len([s for s in spec.selection_conditions if s.evidence_ids]) / max(1, total_sels)
            )
            validated_confidence = round(min(0.40, 0.40 * sel_ratio), 4)
        else:
            # VERIFIED deterministic grounding-support calculation
            total_sels = len(spec.selection_conditions)
            sel_score = (
                len([s for s in spec.selection_conditions if s.evidence_ids]) / max(1, total_sels)
            )
            tech_count = len(spec.attack_techniques)
            tech_score = 1.0 if tech_count == 0 else (
                len([t for t in spec.attack_techniques if t.attack_id.upper() in grounded_tech_ids]) / tech_count
            )
            log_score = 1.0 if has_log_source_support else 0.5
            ev_score = min(1.0, len(spec.evidence_ids) / 2.0)

            score = 0.40 * sel_score + 0.30 * tech_score + 0.20 * log_score + 0.10 * ev_score
            validated_confidence = round(max(0.70, min(1.0, score)), 4)

        return final_status, messages, validated_confidence, field_decisions
