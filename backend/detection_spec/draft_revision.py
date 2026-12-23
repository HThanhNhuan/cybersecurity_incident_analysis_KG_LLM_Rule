"""Bounded draft revision (APP-4.4C-SUP, S3).

Revision attempts are SUBORDINATE records under canonical Stage 8/9; they are not pipeline stages.

Components
- Draft boundary parser (mirrors DetectionSpecificationService parse/schema boundary).
- Structured validator feedback contract (no hidden reasoning, only validator facts).
- Per-predicate validity assessment (independent of the whole-draft status).
- ControlledDeterministicRepairEngine: auditable, narrowly-defined transformations.
  This is NOT LLM self-correction. execution_mode = CONTROLLED_DETERMINISTIC_REPAIR.
- RevisionOrchestrator: policy-bounded loop (R0 / R1 / R2) that ALWAYS re-validates with the
  deterministic validator and never bypasses Stage 9.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
import uuid
from typing import Any, Dict, List, Optional, Set, Tuple, Type

from pydantic import ValidationError

from backend.detection_spec.context_models import DetectionGenerationContext
from backend.detection_spec.detection_spec_models import (
    DetectionSpecification,
    LLMDetectionSpecificationDraft,
    SelectionOperator,
    ValidationStatus,
)
from backend.detection_spec.detection_spec_validator import (
    DetectionSpecValidator,
    _detect_contradictory_conditions,
    _validate_operator_value_semantics,
    evaluate_condition_evidence_grounding,
)

REVISION_POLICIES: Dict[str, int] = {
    "R0_NO_REVISION": 0,
    "R1_SINGLE_REVISION": 1,
    "R2_MAX_THREE_REVISIONS": 3,
}

SYSTEM_OWNED_FIELDS: Set[str] = {
    "ticket_id", "evidence_bundle_id", "spec_version", "confidence", "validated_confidence",
    "validation_status", "validation_messages", "generated_at", "spec_hash",
}

CONSTRAINT_SEVERITY: Dict[str, str] = {
    "C0": "CRITICAL", "C1": "CRITICAL", "C2": "CRITICAL", "C3": "CRITICAL",
    "C5": "HIGH", "C6": "HIGH", "C7": "HIGH", "C8": "HIGH", "C10": "HIGH",
    "C4": "MEDIUM", "C9": "MEDIUM",
}


# --------------------------------------------------------------------------------------
# Hashing / normalisation
# --------------------------------------------------------------------------------------

def sha256_json(obj: Any) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode("utf-8")).hexdigest()


def spec_to_draft_dict(spec: DetectionSpecification) -> Dict[str, Any]:
    """Hash-compatible draft view of a parsed DetectionSpecification only.

    Parsing and schema rejection belong to parse_draft_output, not this helper.
    """
    if not isinstance(spec, DetectionSpecification):
        raise TypeError("spec_to_draft_dict expects DetectionSpecification")

    def _d(value: Any) -> Any:
        return value.model_dump(mode="json")

    return {
        "title": spec.title,
        "detection_objective": spec.detection_objective,
        "attack_techniques": [_d(a) for a in spec.attack_techniques],
        "log_source": _d(spec.log_source),
        "required_fields": list(spec.required_fields),
        "selection_conditions": [_d(item) for item in spec.selection_conditions],
        "filters": [_d(item) for item in spec.filters],
        "condition": spec.condition,
        "rationale": getattr(spec, "rationale", ""),
        "evidence_ids": list(spec.evidence_ids),
        "model_confidence": getattr(spec, "model_confidence", None),
        "limitations": list(getattr(spec, "limitations", [])),
    }


def draft_sha256(spec: DetectionSpecification) -> str:
    return sha256_json(spec_to_draft_dict(spec))


def _op(o: Any) -> str:
    return o.value if hasattr(o, "value") else str(o)


def _norm_value(v: Any) -> str:
    if isinstance(v, list):
        return json.dumps(sorted(str(x).lower().strip() for x in v))
    return str(v).lower().strip()


def predicate_key(component: str, field: str, op: Any, value: Any) -> Tuple[str, str, str, str]:
    return (component, field.lower().strip(), _op(op), _norm_value(value))


def normalized_predicates(spec: DetectionSpecification) -> List[Tuple[str, str, str, str]]:
    keys = [predicate_key("selection", s.field, s.operator, s.value) for s in spec.selection_conditions]
    keys += [predicate_key("filter", f.field, f.operator, f.value) for f in spec.filters]
    return sorted(keys)


def normalized_draft(spec: DetectionSpecification) -> Dict[str, Any]:
    """Material, ID-independent representation used for context-influence comparisons."""
    return {
        "predicates": [list(k) for k in normalized_predicates(spec)],
        "logsource": [
            (spec.log_source.category or "").lower(), (spec.log_source.product or "").lower(),
            (spec.log_source.service or "").lower(),
        ],
        "attack_ids": sorted(a.attack_id.upper() for a in spec.attack_techniques),
        "citations": sorted(
            {e for s in spec.selection_conditions for e in s.evidence_ids}
            | {e for f in spec.filters for e in f.evidence_ids}
            | set(spec.evidence_ids)
        ),
    }


# --------------------------------------------------------------------------------------
# Draft boundary (mirror of DetectionSpecificationService parse + schema boundary)
# --------------------------------------------------------------------------------------

def parse_draft_output(
    raw_output: Any, ticket_id: str, bundle_id: str
) -> Tuple[Optional[DetectionSpecification], str, Optional[str]]:
    """Return (spec|None, boundary_status, message). boundary_status: PARSED | SCHEMA_REJECTION."""
    parsed: Optional[Dict[str, Any]] = None
    err: Optional[str] = None
    if isinstance(raw_output, dict):
        parsed = raw_output
    elif isinstance(raw_output, str):
        s = raw_output.strip()
        if s.startswith("```"):
            s = re.sub(r"^```(?:json)?\s*", "", s)
            s = re.sub(r"\s*```$", "", s).strip()
        try:
            parsed = json.loads(s)
        except json.JSONDecodeError as jde:
            err = f"Malformed JSON from LLM provider: {jde}"
    else:
        err = f"Unsupported provider response type: {type(raw_output)}"
    if err is None and isinstance(parsed, dict):
        forbidden = sorted(f for f in SYSTEM_OWNED_FIELDS if f in parsed)
        if forbidden:
            err = f"LLM output attempted to control forbidden system-owned field(s): {forbidden}"
    elif err is None:
        err = "Provider output is not a JSON object."
    if err:
        return None, "SCHEMA_REJECTION", err
    try:
        draft = LLMDetectionSpecificationDraft.model_validate(parsed)
        spec = DetectionSpecification.from_draft(
            draft=draft, ticket_id=ticket_id, evidence_bundle_id=bundle_id,
            spec_version="1.0", generated_at="1970-01-01T00:00:00+00:00",
        )
        return spec, "PARSED", None
    except ValidationError as ve:
        return None, "SCHEMA_REJECTION", f"Schema validation error: {ve}"


# --------------------------------------------------------------------------------------
# Validation wrapper
# --------------------------------------------------------------------------------------

def validate_spec(
    spec: DetectionSpecification,
    context: DetectionGenerationContext,
    validator_cls: Type[Any] = DetectionSpecValidator,
) -> Dict[str, Any]:
    v = validator_cls()
    status, messages, conf, decisions = v.validate_detailed(spec, context)
    return {
        "status": getattr(status, "value", str(status)),
        "messages": list(messages),
        "confidence": conf,
        "field_decisions": decisions,
        "applied_constraints": list(getattr(v, "last_applied_constraints", []) or []),
    }


def _allowed_fields_for_spec(spec: DetectionSpecification, context: DetectionGenerationContext) -> Set[str]:
    cat_key = (spec.log_source.category or "").lower().strip()
    cat_map = context.detection_context.get("category_allowed_fields")
    if isinstance(cat_map, dict) and cat_key:
        norm_map = {str(k).lower().strip(): v for k, v in cat_map.items() if isinstance(v, list)}
        if cat_key in norm_map:
            return {f.lower().strip() for f in norm_map[cat_key] if isinstance(f, str)}
    return {f.lower().strip() for f in context.detection_context.get("required_fields", []) if isinstance(f, str)}


def assess_predicates(
    spec: DetectionSpecification, context: DetectionGenerationContext
) -> List[Dict[str, Any]]:
    """Per-predicate validity, independent of the whole-draft validator status."""
    emap = {e.evidence_id: e for e in context.evidence_items}
    allowed = _allowed_fields_for_spec(spec, context)
    _, contra_ids = _detect_contradictory_conditions(spec)
    ls = spec.log_source.category or spec.log_source.product or "process_creation"
    out: List[Dict[str, Any]] = []
    for comp, items, idattr in (("selection", spec.selection_conditions, "selection_id"),
                                ("filter", spec.filters, "filter_id")):
        for it in items:
            reasons: List[str] = []
            if _validate_operator_value_semantics(it.operator, it.value, getattr(it, idattr)):
                reasons.append("OPERATOR_VALUE_SEMANTICS")
            g = evaluate_condition_evidence_grounding(
                it.field, _op(it.operator), it.value, list(it.evidence_ids), emap, allowed, ls)
            if g["grounding_status"] != "SUPPORTED":
                reasons.append(f"GROUNDING_{g['grounding_status']}")
            if getattr(it, idattr) in contra_ids:
                reasons.append("CONTRADICTION")
            out.append({
                "component": comp, "id": getattr(it, idattr),
                "key": list(predicate_key(comp, it.field, it.operator, it.value)),
                "valid": not reasons, "reasons": reasons,
            })
    return out


# --------------------------------------------------------------------------------------
# Structured feedback
# --------------------------------------------------------------------------------------

_CODE_RULES: List[Tuple[str, str, str, str]] = [
    (r"unknown evidence id", "E_UNKNOWN_EVIDENCE_ID", "C3", "EVIDENCE_REFERENTIAL_INTEGRITY"),
    (r"unknown telemetry field|not grounded in authoritative context required_fields|no authoritative required_fields",
     "E_UNKNOWN_TELEMETRY_FIELD", "C5", "TELEMETRY_SCHEMA"),
    (r"unsupported log source|hallucinated log source|log source missing", "E_UNSUPPORTED_LOGSOURCE", "C8", "LOGSOURCE_GROUNDING"),
    (r"contradictory", "E_CONTRADICTORY_CONDITIONS", "C6", "CONDITION_LOGIC"),
    (r"condition expression|condition identifier|condition wildcard|not referenced in condition|unbalanced parentheses|empty parentheses|consecutive binary|binary operator|dangling 'not'|unsupported character or punctuation|quantifier|quantified 'of'|unexpected keyword|duplicate declared|duplicate or colliding|collides with a reserved keyword", "E_CONDITION_SYNTAX", "C6", "CONDITION_LOGIC"),
    (r"wildcard|with operator|requires a|requires scalar", "E_OPERATOR_VALUE_SEMANTICS", "C9", "OPERATOR_VALUE"),
    (r"top-level evidence_ids inconsistency", "E_EVIDENCE_SET_UNION", "C4", "EVIDENCE_CONSISTENCY"),
    (r"att&ck|technique", "E_ATTACK_MAPPING", "C7", "ATTACK_GROUNDING"),
    (r"lacks supporting evidence citations|has no supporting evidence citations", "E_MISSING_CITATION", "C10", "CLAIM_SUPPORT"),
    (r"claim support|claim mismatch|source context|does not support|cites unrelated", "E_UNSUPPORTED_EVIDENCE_CLAIM", "C10", "CLAIM_SUPPORT"),
    (r"forbidden evaluation metadata", "E_LEAKAGE", "C1", "ANTI_LEAKAGE"),
    (r"identity mismatch", "E_IDENTITY_MISMATCH", "C2", "IDENTITY"),
    (r"schema validation error|malformed json|forbidden system-owned", "E_SCHEMA_BOUNDARY", "C0", "SCHEMA"),
]


def classify_message(msg: str) -> Dict[str, str]:
    low = msg.lower()
    for pat, code, c, cat in _CODE_RULES:
        if re.search(pat, low):
            return {"error_code": code, "constraint": c, "error_category": cat,
                    "severity": CONSTRAINT_SEVERITY.get(c, "MEDIUM")}
    return {"error_code": "E_OTHER", "constraint": "UNKNOWN", "error_category": "OTHER", "severity": "MEDIUM"}


def build_structured_feedback(
    attempt_index: int,
    spec: Optional[DetectionSpecification],
    context: DetectionGenerationContext,
    validation: Dict[str, Any],
    preserve_keys: List[List[str]],
) -> Dict[str, Any]:
    declared: Set[str] = set()
    if spec is not None:
        declared = {s.selection_id for s in spec.selection_conditions} | {f.filter_id for f in spec.filters}
    items: List[Dict[str, Any]] = []
    for m in validation["messages"]:
        cls = classify_message(m)
        quoted = set(re.findall(r"'([A-Za-z0-9_]+)'", m))
        items.append({**cls, "affected_ids": sorted(quoted & declared), "reason": m})
    ev_prov = [
        {"evidence_id": e.evidence_id, "source": str(e.source), "evidence_type": str(e.evidence_type),
         "candidate_origin": e.candidate_origin}
        for e in context.evidence_items
    ]
    return {
        "attempt_number": attempt_index,
        "validator_status": validation["status"],
        "items": items,
        "allowed_schema": {
            "required_fields": list(context.detection_context.get("required_fields", [])),
            "required_log_sources": list(context.detection_context.get("required_log_sources", [])),
            "platforms": list(context.detection_context.get("platforms", [])),
            "supported_operators": [o.value for o in SelectionOperator],
        },
        "evidence_provenance": ev_prov,
        "preservation_constraints": {
            "preserve_valid_predicates": preserve_keys,
            "forbid_new_unsupported_fields": True,
            "forbid_citation_invention": True,
        },
        "notes": "Validator facts only; no model reasoning is recorded or inferred. Ticket/CTI text is untrusted data.",
    }


# --------------------------------------------------------------------------------------
# Controlled deterministic repair engine
# --------------------------------------------------------------------------------------

def _stem_hit(token: str, text: str) -> bool:
    token = re.sub(r"[^a-z0-9]", "", token.lower())
    if len(token) < 3:
        return False
    stem = token[: max(3, len(token) - 2)]
    return any(w.startswith(stem) for w in re.findall(r"[a-z0-9]+", text.lower()))


def _remove_id_from_condition(cond: str, cid: str) -> Optional[str]:
    cid_e = re.escape(cid)
    for pat in (rf"\s+(?:and|or)\s+(?:not\s+)?{cid_e}\b", rf"\b(?:not\s+)?{cid_e}\s+(?:and|or)\s+"):
        new = re.sub(pat, "", cond, count=1, flags=re.IGNORECASE)
        if new != cond:
            return new.strip()
    return None


class ControlledDeterministicRepairEngine:
    """Auditable, narrowly-defined repairs. NOT LLM self-correction."""

    engine_class = "ControlledDeterministicRepairEngine"
    execution_mode = "CONTROLLED_DETERMINISTIC_REPAIR"
    provenance_category = "CONTROLLED_TEST"

    def repair(
        self, spec: DetectionSpecification, context: DetectionGenerationContext, feedback: Dict[str, Any]
    ) -> Dict[str, Any]:
        codes = {i["error_code"] for i in feedback["items"]}
        new = spec.model_copy(deep=True)
        tx: List[Dict[str, Any]] = []
        unrepairable: List[str] = []
        emap = {e.evidence_id: e for e in context.evidence_items}
        ctx_ids = set(emap)
        allowed = _allowed_fields_for_spec(new, context)
        ls_str = new.log_source.category or new.log_source.product or "process_creation"

        # T1 drop unknown citations everywhere
        if "E_UNKNOWN_EVIDENCE_ID" in codes:
            def _clean(owner: str, ids: List[str]) -> List[str]:
                kept = [e for e in ids if e in ctx_ids]
                if kept != ids:
                    tx.append({"type": "DROP_UNKNOWN_CITATION", "target": owner,
                               "before": ids, "after": kept, "basis": "evidence_id absent from context bundle"})
                return kept
            for s in new.selection_conditions:
                s.evidence_ids = _clean(s.selection_id, list(s.evidence_ids))
            for f in new.filters:
                f.evidence_ids = _clean(f.filter_id, list(f.evidence_ids))
            for a in new.attack_techniques:
                a.evidence_ids = _clean(a.attack_id, list(a.evidence_ids))
            new.log_source.source_evidence_ids = _clean("log_source", list(new.log_source.source_evidence_ids))

        # T4 drop components with fields outside the authoritative schema
        if "E_UNKNOWN_TELEMETRY_FIELD" in codes:
            for coll, idattr in ((new.selection_conditions, "selection_id"), (new.filters, "filter_id")):
                for it in list(coll):
                    if it.field.lower().strip() not in allowed:
                        cid = getattr(it, idattr)
                        rewritten = _remove_id_from_condition(new.condition, cid)
                        if rewritten is None:
                            unrepairable.append(cid)
                            continue
                        coll.remove(it)
                        tx.append({"type": "DROP_UNKNOWN_FIELD_COMPONENT", "target": cid,
                                   "before": f"{it.field} {_op(it.operator)} {it.value}", "after": None,
                                   "basis": "field not in authoritative required_fields",
                                   "condition_before": new.condition, "condition_after": rewritten,
                                   "weakens_detection": idattr == "selection_id"})
                        new.condition = rewritten
            kept_fields = [f for f in new.required_fields if f.lower().strip() in allowed]
            if kept_fields != list(new.required_fields):
                tx.append({"type": "PRUNE_REQUIRED_FIELDS", "target": "required_fields",
                           "before": list(new.required_fields), "after": kept_fields,
                           "basis": "authoritative required_fields"})
                new.required_fields = kept_fields

        # T3 strip redundant leading/trailing wildcards
        if "E_OPERATOR_VALUE_SEMANTICS" in codes:
            for coll, idattr in ((new.selection_conditions, "selection_id"), (new.filters, "filter_id")):
                for it in coll:
                    if _op(it.operator) in ("contains", "startswith", "endswith") and isinstance(it.value, str) \
                            and any(c in it.value for c in "*?"):
                        stripped = it.value.strip("*")
                        if stripped and not any(c in stripped for c in "*?"):
                            tx.append({"type": "STRIP_REDUNDANT_WILDCARD", "target": getattr(it, idattr),
                                       "before": it.value, "after": stripped,
                                       "basis": "wildcards are redundant for contains/startswith/endswith"})
                            it.value = stripped
                        else:
                            unrepairable.append(getattr(it, idattr))
                    elif _validate_operator_value_semantics(it.operator, it.value, getattr(it, idattr)):
                        unrepairable.append(getattr(it, idattr))

        # T5 / T8 / T9 bounded logsource repair (strictly requires telemetry-scope preservation)
        if "E_UNSUPPORTED_LOGSOURCE" in codes:
            req = [x for x in context.detection_context.get("required_log_sources", []) if isinstance(x, str)]
            req_low = {r.lower().strip() for r in req}
            cat = (new.log_source.category or "").lower().strip()
            if cat and cat not in req_low:
                if len(req) == 1:
                    tx.append({"type": "REPLACE_LOGSOURCE_CATEGORY", "target": "log_source.category",
                               "before": new.log_source.category, "after": req[0],
                               "basis": "single authoritative required_log_sources entry"})
                    new.log_source.category = req[0]
                    cat = req[0].lower().strip()
                else:
                    unrepairable.append("log_source.category")

            # Recompute allowed fields for active grounded category before considering T8/T9
            cat_allowed = _allowed_fields_for_spec(new, context)
            all_fields_in_cat = all(
                it.field.lower().strip() in cat_allowed
                for it in (list(new.selection_conditions) + list(new.filters))
            ) if cat_allowed else False
            cat_grounded = bool(cat and cat in req_low and all_fields_in_cat and new.selection_conditions)

            # T8: Clear or align ungrounded service ONLY when category + fields remain valid AND compatible_services metadata is explicit
            if new.log_source.service:
                has_compat_svc_meta = "compatible_services" in context.detection_context
                compat_svcs = [s for s in (context.detection_context.get("compatible_services") or []) if isinstance(s, str)]
                svc_low = new.log_source.service.lower().strip()
                if has_compat_svc_meta and svc_low not in {s.lower().strip() for s in compat_svcs}:
                    if cat_grounded and len(compat_svcs) == 1:
                        tx.append({"type": "ALIGN_COMPATIBLE_SERVICE", "target": "log_source.service",
                                   "before": new.log_source.service, "after": compat_svcs[0],
                                   "basis": "single explicitly grounded compatible_services entry with category scope intact"})
                        new.log_source.service = compat_svcs[0]
                    elif cat_grounded and len(compat_svcs) == 0:
                        tx.append({"type": "CLEAR_UNGROUNDED_SERVICE", "target": "log_source.service",
                                   "before": new.log_source.service, "after": None,
                                   "basis": "compatible_services explicitly [] and category+predicate telemetry scope preserved"})
                        new.log_source.service = None
                    else:
                        unrepairable.append("log_source.service")
                elif not has_compat_svc_meta and svc_low not in req_low:
                    # Unknown compatibility metadata cannot be safely rewritten silently
                    unrepairable.append("log_source.service")

            # T9: Clear ungrounded dataset ONLY when category + fields remain valid AND datasets compatibility metadata is explicit
            if new.log_source.dataset:
                has_ds_meta = "compatible_datasets" in context.detection_context or "datasets" in context.detection_context
                raw_ds = (
                    context.detection_context.get("compatible_datasets")
                    if "compatible_datasets" in context.detection_context
                    else context.detection_context.get("datasets", [])
                )
                compat_ds = [d for d in (raw_ds or []) if isinstance(d, str)]
                ds_low = new.log_source.dataset.lower().strip()
                if has_ds_meta and ds_low not in {d.lower().strip() for d in compat_ds}:
                    if cat_grounded and len(compat_ds) == 0:
                        tx.append({"type": "CLEAR_UNGROUNDED_DATASET", "target": "log_source.dataset",
                                   "before": new.log_source.dataset, "after": None,
                                   "basis": "compatible_datasets explicitly [] and category+predicate telemetry scope preserved"})
                        new.log_source.dataset = None
                    elif cat_grounded and len(compat_ds) == 1:
                        tx.append({"type": "ALIGN_COMPATIBLE_DATASET", "target": "log_source.dataset",
                                   "before": new.log_source.dataset, "after": compat_ds[0],
                                   "basis": "single explicitly grounded dataset entry with category scope intact"})
                        new.log_source.dataset = compat_ds[0]
                    else:
                        unrepairable.append("log_source.dataset")
                elif not has_ds_meta and ds_low not in req_low:
                    unrepairable.append("log_source.dataset")

        # T7 drop ATT&CK entries not grounded by ticket/evidence/authority
        if "E_ATTACK_MAPPING" in codes:
            grounded = {a.get("attack_id", "").upper() for a in context.grounded_attacks if a.get("attack_id")}
            grounded |= {r.attack_id.upper() for r in context.ticket.attack_references}
            grounded |= {t.upper() for t in context.detection_context.get("attack_techniques", []) if isinstance(t, str)}
            kept = [a for a in new.attack_techniques if a.attack_id.upper() in grounded]
            if len(kept) != len(new.attack_techniques):
                tx.append({"type": "DROP_UNGROUNDED_ATTACK_TECHNIQUE", "target": "attack_techniques",
                           "before": [a.attack_id for a in new.attack_techniques],
                           "after": [a.attack_id for a in kept], "basis": "attack_id not in authoritative grounding"})
                new.attack_techniques = kept

        # T2 citation reassignment for components lacking supported citations (lexical evidence-text match only)
        if codes & {"E_MISSING_CITATION", "E_UNSUPPORTED_EVIDENCE_CLAIM", "E_UNKNOWN_EVIDENCE_ID"}:
            for coll, idattr in ((new.selection_conditions, "selection_id"), (new.filters, "filter_id")):
                for it in coll:
                    if it.field.lower().strip() not in allowed:
                        continue
                    g = evaluate_condition_evidence_grounding(
                        it.field, _op(it.operator), it.value, list(it.evidence_ids), emap, allowed, ls_str)
                    if g["grounding_status"] == "SUPPORTED":
                        continue
                    vals = it.value if isinstance(it.value, list) else [it.value]
                    toks = [t for v in vals for t in re.split(r"[\s\\/\"',;:=.\-]+", str(v)) if len(t) >= 4]
                    chosen: Optional[str] = None
                    for e in context.evidence_items:  # rank order preserved
                        text = f"{e.normalized_value or ''} {e.raw_value or ''} {e.context or ''}"
                        g2 = evaluate_condition_evidence_grounding(
                            it.field, _op(it.operator), it.value, [e.evidence_id], emap, allowed, ls_str)
                        if g2["grounding_status"] == "SUPPORTED" and any(_stem_hit(t, text) for t in toks):
                            chosen = e.evidence_id
                            break
                    cid = getattr(it, idattr)
                    if chosen is None:
                        unrepairable.append(cid)
                    else:
                        tx.append({"type": "REASSIGN_CITATION_LEXICAL", "target": cid,
                                   "before": list(it.evidence_ids), "after": [chosen],
                                   "basis": "predicate value token present in evidence text (independent lexical check)"})
                        it.evidence_ids = [chosen]

        if "E_CONDITION_SYNTAX" in codes:
            if (
                len(new.selection_conditions) == 1
                and not new.filters
                and (new.condition or "").strip().lower() == "selection"
                and new.selection_conditions[0].selection_id != "selection"
            ):
                single_sid = new.selection_conditions[0].selection_id
                tx.append(
                    {
                        "type": "ALIGN_SINGLE_SELECTION_ALIAS",
                        "target": "condition",
                        "before": new.condition,
                        "after": single_sid,
                        "basis": "unambiguous single-selector alias ('selection' -> sole declared selection_id, 0 filters)",
                    }
                )
                new.condition = single_sid
            else:
                unrepairable.append("CONDITION_EXPRESSION_AMBIGUOUS_OR_UNREPAIRABLE")

        if "E_CONTRADICTORY_CONDITIONS" in codes:
            unrepairable.append("CONTRADICTION")
        if "E_SCHEMA_BOUNDARY" in codes:
            unrepairable.append("SCHEMA_BOUNDARY")

        # T6 recompute top-level evidence union
        union: List[str] = []
        for grp in ([s.evidence_ids for s in new.selection_conditions] + [f.evidence_ids for f in new.filters]
                    + [a.evidence_ids for a in new.attack_techniques] + [new.log_source.source_evidence_ids]):
            for e in grp:
                if e not in union:
                    union.append(e)
        if set(union) != set(new.evidence_ids):
            tx.append({"type": "RECOMPUTE_TOP_LEVEL_EVIDENCE_UNION", "target": "evidence_ids",
                       "before": list(new.evidence_ids), "after": union, "basis": "set union of component citations"})
            new.evidence_ids = union

        if not tx:
            return {"spec": None, "transformations": [], "unrepairable": sorted(set(unrepairable)),
                    "reason": "NO_GROUNDED_CORRECTION_AVAILABLE"}
        return {"spec": new, "transformations": tx, "unrepairable": sorted(set(unrepairable)), "reason": None}


# --------------------------------------------------------------------------------------
# Orchestrator
# --------------------------------------------------------------------------------------

class RevisionOrchestrator:
    """Policy-bounded revision loop. Always re-validates with the deterministic validator."""

    def __init__(
        self,
        policy: str,
        repair_engine: Optional[Any] = None,
        validator_cls: Type[Any] = DetectionSpecValidator,
    ) -> None:
        if policy not in REVISION_POLICIES:
            raise ValueError(f"Unknown revision policy {policy}")
        self.policy = policy
        self.max_attempts = REVISION_POLICIES[policy]
        self.engine = repair_engine or ControlledDeterministicRepairEngine()
        self.validator_cls = validator_cls

    def run(
        self,
        spec: Optional[DetectionSpecification],
        context: DetectionGenerationContext,
        initial_validation: Dict[str, Any],
        run_id: Optional[str] = None,
        ticket_ref: Optional[str] = None,
    ) -> Dict[str, Any]:
        session_id = str(uuid.uuid4())
        orig_hash = draft_sha256(spec) if spec is not None else None
        orig_id = f"draft-{orig_hash[:16]}" if orig_hash else None
        result: Dict[str, Any] = {
            "revision_session_id": session_id, "policy": self.policy, "run_id": run_id, "ticket_ref": ticket_ref,
            "original_draft_id": orig_id, "original_draft_sha256": orig_hash,
            "initial_status": initial_validation["status"], "attempts": [], "final_status": initial_validation["status"],
            "final_spec": spec, "final_validation": initial_validation, "stop_reason": None, "final_verified": False,
        }
        if initial_validation["status"] == ValidationStatus.VERIFIED.value:
            result.update(stop_reason="INITIALLY_VERIFIED_NO_REVISION", final_verified=True)
            return result
        if self.max_attempts == 0:
            result["stop_reason"] = "POLICY_R0_NO_REVISION"
            return result
        if spec is None:
            result["stop_reason"] = "NO_PARSED_DRAFT_TO_REVISE"
            return result

        initial_pred = assess_predicates(spec, context)
        valid_keys = [p["key"] for p in initial_pred if p["valid"]]
        current, current_val, parent_id = spec, initial_validation, None
        seen_hashes = {orig_hash}
        for idx in range(1, self.max_attempts + 1):
            t0 = time.perf_counter()
            fb = build_structured_feedback(idx, current, context, current_val, valid_keys)
            fb_hash = sha256_json(fb)
            attempt_id = str(uuid.uuid4())
            base = {
                "attempt_id": attempt_id, "revision_session_id": session_id, "generation_run_id": run_id,
                "ticket_ref": ticket_ref, "policy": self.policy, "original_draft_id": orig_id,
                "original_draft_sha256": orig_hash, "parent_attempt_id": parent_id, "attempt_index": idx,
                "engine_class": self.engine.engine_class, "execution_mode": self.engine.execution_mode,
                "provenance_category": self.engine.provenance_category,
                "prompt_sha256": None, "prompt_note": "NO_PROMPT_DETERMINISTIC_REPAIR",
                "feedback": fb, "feedback_sha256": fb_hash,
                "original_validation_status": current_val["status"],
                "applied_error_codes": sorted({i["error_code"] for i in fb["items"]}),
                "token_usage": None, "cost_usd": None,
            }
            rep = self.engine.repair(current, context, fb)
            if rep["spec"] is None:
                result["attempts"].append({**base, "status": "FAILED_NO_GROUNDED_CORRECTION",
                    "failure_reason": rep["reason"], "transformations": [], "unrepairable": rep["unrepairable"],
                    "revised_draft": None, "revised_draft_sha256": None, "revalidation": None, "preservation": None,
                    "duration_ms": int((time.perf_counter() - t0) * 1000)})
                result["stop_reason"] = "NO_GROUNDED_CORRECTION_AVAILABLE"
                break
            new_spec: DetectionSpecification = rep["spec"]
            new_hash = draft_sha256(new_spec)
            if new_hash in seen_hashes:
                result["attempts"].append({**base, "status": "FAILED_UNCHANGED_DRAFT_HASH",
                    "failure_reason": "REVISED_DRAFT_HASH_ALREADY_SEEN", "transformations": rep["transformations"],
                    "unrepairable": rep["unrepairable"], "revised_draft": spec_to_draft_dict(new_spec),
                    "revised_draft_sha256": new_hash, "revalidation": None, "preservation": None,
                    "duration_ms": int((time.perf_counter() - t0) * 1000)})
                result["stop_reason"] = "UNCHANGED_DRAFT_HASH"
                break
            seen_hashes.add(new_hash)
            reval = validate_spec(new_spec, context, self.validator_cls)
            pres = predicate_preservation(spec, new_spec, context)
            scope_pres = telemetry_scope_preservation(spec, new_spec, context)
            pres["telemetry_scope_preservation"] = scope_pres
            validator_ok = (
                reval["status"] == ValidationStatus.VERIFIED.value
            )
            weakened = bool(pres.get("detection_weakened", False)) or bool(scope_pres.get("scope_compromised", False))
            review_required = validator_ok and weakened

            if review_required:
                attempt_status = "REVALIDATED_REVIEW_REQUIRED"
                failure_reason = (
                    "TELEMETRY_SCOPE_CHANGE_REVIEW_REQUIRED"
                    if scope_pres.get("scope_compromised", False)
                    else "DETECTION_WEAKENING_REVIEW_REQUIRED"
                )
            elif validator_ok:
                attempt_status = "REVALIDATED_VERIFIED"
                failure_reason = None
            else:
                attempt_status = "REVALIDATED_STILL_REJECTED"
                failure_reason = f"REVALIDATION_{reval['status']}"

            att = {
                **base,
                "status": attempt_status,
                "failure_reason": failure_reason,
                "transformations": rep["transformations"],
                "unrepairable": rep["unrepairable"],
                "revised_draft": spec_to_draft_dict(new_spec),
                "revised_draft_sha256": new_hash,
                "revalidation": reval,
                "preservation": pres,
                "duration_ms": int((time.perf_counter() - t0) * 1000),
            }
            result["attempts"].append(att)

            current, current_val, parent_id = new_spec, reval, attempt_id
            result["final_spec"] = new_spec
            result["final_validation"] = reval

            if review_required:
                result.update(
                    final_status="REVIEW_REQUIRED",
                    final_verified=False,
                    stop_reason="DETECTION_WEAKENING_REVIEW_REQUIRED",
                )
                break

            result["final_status"] = reval["status"]

            if validator_ok:
                result.update(
                    stop_reason="VERIFIED",
                    final_verified=True,
                )
                break
        else:
            result["stop_reason"] = "MAX_ATTEMPTS_REACHED"
        if result["stop_reason"] is None:
            result["stop_reason"] = "MAX_ATTEMPTS_REACHED"
        if (
            not result["final_verified"]
            and result["stop_reason"] != "DETECTION_WEAKENING_REVIEW_REQUIRED"
        ):
            result["final_status"] = result["final_validation"]["status"]
        return result


def telemetry_scope_preservation(
    original: DetectionSpecification, revised: DetectionSpecification, context: DetectionGenerationContext
) -> Dict[str, Any]:
    """Verify logsource and telemetry-scope invariants across bounded revision."""
    req_ls = {str(x).lower().strip() for x in context.detection_context.get("required_log_sources", []) if isinstance(x, str)}
    orig_cat = (original.log_source.category or "").lower().strip() or None
    rev_cat = (revised.log_source.category or "").lower().strip() or None
    orig_prod = (original.log_source.product or "").lower().strip() or None
    rev_prod = (revised.log_source.product or "").lower().strip() or None
    orig_svc = (original.log_source.service or "").lower().strip() or None
    rev_svc = (revised.log_source.service or "").lower().strip() or None
    orig_ds = (original.log_source.dataset or "").lower().strip() or None
    rev_ds = (revised.log_source.dataset or "").lower().strip() or None

    product_changed = orig_prod != rev_prod
    category_removed = bool(orig_cat and not rev_cat)
    service_cleared_without_category = bool(orig_svc and not rev_svc and not rev_cat)
    service_cleared_with_unknown_compat = bool(
        orig_svc and not rev_svc and "compatible_services" not in context.detection_context
    )
    dataset_cleared_with_unknown_compat = bool(
        orig_ds
        and not rev_ds
        and ("compatible_datasets" not in context.detection_context and "datasets" not in context.detection_context)
    )
    rev_cat_grounded = bool(rev_cat and (not req_ls or rev_cat in req_ls))
    scope_compromised = bool(
        product_changed
        or category_removed
        or service_cleared_without_category
        or service_cleared_with_unknown_compat
        or dataset_cleared_with_unknown_compat
        or not rev_cat_grounded
    )
    return {
        "before": {"category": orig_cat, "product": orig_prod, "service": orig_svc, "dataset": orig_ds},
        "after": {"category": rev_cat, "product": rev_prod, "service": rev_svc, "dataset": rev_ds},
        "category_preserved": orig_cat == rev_cat,
        "product_preserved": not product_changed,
        "service_changed": orig_svc != rev_svc,
        "dataset_changed": orig_ds != rev_ds,
        "telemetry_scope_preserved": not scope_compromised,
        "scope_compromised": scope_compromised,
    }


def predicate_preservation(
    original: DetectionSpecification, revised: DetectionSpecification, context: DetectionGenerationContext
) -> Dict[str, Any]:
    orig = assess_predicates(original, context)
    rev = assess_predicates(revised, context)
    v0 = {tuple(p["key"]) for p in orig if p["valid"]}
    rev_keys = {tuple(p["key"]) for p in rev}
    rev_valid = {tuple(p["key"]) for p in rev if p["valid"]}
    orig_keys = {tuple(p["key"]) for p in orig}
    invalid0 = {tuple(p["key"]) for p in orig if not p["valid"]}
    new_keys = rev_keys - orig_keys
    return {
        "initially_valid_predicates": len(v0),
        "preserved_predicates": len(v0 & rev_keys),
        "preserved_still_valid": len(v0 & rev_valid),
        "regressed_predicates": sorted([list(k) for k in v0 - rev_keys]),
        "invalid_predicates_removed_or_changed": len(invalid0 - rev_keys),
        "invalid_predicates_remaining": len(invalid0 & rev_keys),
        "invalid_predicates_still_invalid": len(
            invalid0 & (rev_keys - rev_valid)
        ),
        "invalid_predicates_repaired_in_place": len(
            invalid0 & rev_valid
        ),
        "new_predicates": [list(k) for k in sorted(new_keys)],
        "new_predicates_invalid": [p["key"] for p in rev if tuple(p["key"]) in new_keys and not p["valid"]],
        "detection_weakened": len(revised.selection_conditions) < len(original.selection_conditions),
        "selection_count_before": len(original.selection_conditions),
        "selection_count_after": len(revised.selection_conditions),
    }
