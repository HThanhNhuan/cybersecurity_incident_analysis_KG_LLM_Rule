"""Deterministic Sigma Rule Compiler from Grounded Detection Specifications (Phase RULE-1)."""

import hashlib
import re
from typing import Any, Dict, List, Optional, Set, Tuple, Union
import uuid

from backend.detection_spec.context_models import DetectionGenerationContext
from backend.detection_spec.detection_spec_models import (
    ATTACK_ID_PATTERN,
    DetectionFilter,
    DetectionSelection,
    DetectionSpecification,
    SelectionOperator,
    ValidationStatus,
)
from backend.detection_spec.detection_spec_serializer import compute_detection_spec_hash
from backend.rule_generation.sigma_models import (
    SigmaCompilationIssue,
    SigmaCompilationManifest,
    SigmaCompilationResult,
    SigmaCompilationStatus,
    SigmaDetection,
    SigmaLevel,
    SigmaLogSource,
    SigmaModifier,
    SigmaPredicateProvenance,
    SigmaRule,
    SigmaStatus,
)
from backend.rule_generation.sigma_serializer import (
    compute_sigma_rule_hash,
    serialize_sigma_rule,
)
from backend.rule_generation.sigma_validator import SigmaRuleValidator


# Controlled operator allowlist mapping to Sigma modifiers
SUPPORTED_OPERATOR_MAP: Dict[SelectionOperator, Optional[str]] = {
    SelectionOperator.EQUALS: None,
    SelectionOperator.CONTAINS: SigmaModifier.CONTAINS.value,
    SelectionOperator.STARTSWITH: SigmaModifier.STARTSWITH.value,
    SelectionOperator.ENDSWITH: SigmaModifier.ENDSWITH.value,
    SelectionOperator.REGEX: SigmaModifier.RE.value,
    SelectionOperator.IN: None,
}

CONDITION_TOKEN_REGEX = re.compile(r"[A-Za-z0-9_*]+")
KNOWN_CONDITION_KEYWORDS: Set[str] = {
    "and", "or", "not", "all", "any", "of", "them", "1", "2", "3", "4", "5", "true", "false", "in"
}


DECLARED_IDENTIFIER_REGEX = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _tokenize_condition_strict(expr: str) -> Tuple[List[Tuple[str, str]], Optional[str]]:
    """Lex complete condition string without silently ignoring unsupported characters."""
    tokens: List[Tuple[str, str]] = []
    pos = 0
    n = len(expr)
    while pos < n:
        ch = expr[pos]
        if ch.isspace():
            pos += 1
            continue
        if ch == "(":
            tokens.append(("LPAREN", "("))
            pos += 1
            continue
        if ch == ")":
            tokens.append(("RPAREN", ")"))
            pos += 1
            continue
        m = re.match(r"[A-Za-z0-9_*]+", expr[pos:])
        if m:
            word = m.group(0)
            tokens.append(("WORD", word))
            pos += len(word)
            continue
        return [], f"Unsupported character or punctuation '{ch}' at position {pos} in condition expression."
    return tokens, None


def validate_condition_expression_contract(
    cond_str: str,
    declared_selection_ids: List[str],
    declared_filter_ids: List[str],
) -> Tuple[str, List[Dict[str, Any]]]:
    """Authoritative condition grammar, referential integrity, and predicate-coverage check.

    Shared by DetectionSpecValidator (C6) and DeterministicSigmaCompiler so both enforce the exact same contract.
    Returns (final_condition, list_of_issue_dicts) where each issue dict has keys: code, message, field, details.
    """
    issues: List[Dict[str, Any]] = []
    cond_clean = (cond_str or "").strip()

    # 1. Validate declared selection/filter identifier uniqueness and reserved keyword collisions
    seen_sels: Set[str] = set()
    seen_flts: Set[str] = set()
    for sid in declared_selection_ids:
        if sid in seen_sels:
            issues.append(
                {
                    "code": "MALFORMED_CONDITION",
                    "message": f"Duplicate declared selection identifier '{sid}'.",
                    "field": "selection_conditions",
                    "details": {"identifier": sid},
                }
            )
            return cond_clean, issues
        seen_sels.add(sid)
        if not DECLARED_IDENTIFIER_REGEX.match(sid) or sid.lower() in KNOWN_CONDITION_KEYWORDS or sid.isdigit():
            issues.append(
                {
                    "code": "MALFORMED_CONDITION",
                    "message": f"Declared selection identifier '{sid}' is invalid or collides with a reserved keyword.",
                    "field": "selection_conditions",
                    "details": {"identifier": sid},
                }
            )
            return cond_clean, issues

    for fid in declared_filter_ids:
        if fid in seen_flts or fid in seen_sels:
            issues.append(
                {
                    "code": "MALFORMED_CONDITION",
                    "message": f"Duplicate or colliding declared filter identifier '{fid}'.",
                    "field": "filters",
                    "details": {"identifier": fid},
                }
            )
            return cond_clean, issues
        seen_flts.add(fid)
        if not DECLARED_IDENTIFIER_REGEX.match(fid) or fid.lower() in KNOWN_CONDITION_KEYWORDS or fid.isdigit():
            issues.append(
                {
                    "code": "MALFORMED_CONDITION",
                    "message": f"Declared filter identifier '{fid}' is invalid or collides with a reserved keyword.",
                    "field": "filters",
                    "details": {"identifier": fid},
                }
            )
            return cond_clean, issues

    declared_ids = seen_sels | seen_flts

    if not cond_clean or cond_clean.lower() == "none":
        if declared_selection_ids:
            issues.append(
                {
                    "code": "MALFORMED_CONDITION",
                    "message": "Condition expression is empty or 'none' despite presence of selection conditions.",
                    "field": "condition",
                    "details": {"condition": cond_clean},
                }
            )
        return cond_clean, issues

    # 2. Unambiguous single-selection alias canonicalization (0 filters)
    final_condition = cond_clean
    if len(declared_ids) == 1 and not declared_filter_ids and cond_clean.lower() == "selection":
        single_id = next(iter(declared_ids))
        if single_id != "selection":
            final_condition = single_id

    # 3. Complete strict tokenization (no silently ignored characters)
    tokens, lex_err = _tokenize_condition_strict(final_condition)
    if lex_err:
        issues.append(
            {
                "code": "MALFORMED_CONDITION",
                "message": lex_err,
                "field": "condition",
                "details": {"condition": final_condition},
            }
        )
        return final_condition, issues

    # 4. Recursive-descent parser:
    #    expr    := or_expr
    #    or_expr := and_expr ('or' and_expr)*
    #    and_expr:= not_expr ('and' not_expr)*
    #    not_expr:= 'not' not_expr | primary
    #    primary := '(' expr ')' | QUANTIFIER 'of' (WILDCARD | 'them') | IDENT
    referenced_ids: Set[str] = set()
    idx = 0

    def _peek() -> Optional[Tuple[str, str]]:
        return tokens[idx] if idx < len(tokens) else None

    def _consume() -> Tuple[str, str]:
        nonlocal idx
        tok = tokens[idx]
        idx += 1
        return tok

    def _parse_or() -> None:
        _parse_and()
        while True:
            tok = _peek()
            if tok and tok[0] == "WORD" and tok[1].lower() == "or":
                _consume()
                _parse_and()
            else:
                break

    def _parse_and() -> None:
        _parse_not()
        while True:
            tok = _peek()
            if tok and tok[0] == "WORD" and tok[1].lower() == "and":
                _consume()
                _parse_not()
            else:
                break

    def _parse_not() -> None:
        tok = _peek()
        if tok and tok[0] == "WORD" and tok[1].lower() == "not":
            _consume()
            _parse_not()
        else:
            _parse_primary()

    def _parse_primary() -> None:
        tok = _peek()
        if tok is None:
            raise ValueError("MALFORMED_CONDITION::Unexpected end of condition expression.")
        kind, val = tok
        if kind == "LPAREN":
            _consume()
            if _peek() is not None and _peek() == ("RPAREN", ")"):
                raise ValueError("MALFORMED_CONDITION::Empty parentheses '()' in condition expression.")
            _parse_or()
            closing = _peek()
            if closing is None or closing[0] != "RPAREN":
                raise ValueError("MALFORMED_CONDITION::Unbalanced parentheses in condition expression.")
            _consume()
            return

        if kind == "RPAREN":
            raise ValueError("MALFORMED_CONDITION::Unexpected closing parenthesis ')' in condition expression.")

        # WORD token
        _consume()
        low = val.lower()

        # Quantified expression: ('all' | 'any' | <positive int>) 'of' (<wildcard*> | 'them')
        is_quant_word = low in ("all", "any")
        is_int_word = val.isdigit()
        if is_quant_word or is_int_word:
            if is_int_word and int(val) < 1:
                raise ValueError(f"MALFORMED_CONDITION::Invalid quantifier '{val}' in condition expression: must be >= 1.")
            nxt = _peek()
            if nxt is None or nxt[0] != "WORD" or nxt[1].lower() != "of":
                raise ValueError(f"MALFORMED_CONDITION::Quantifier '{val}' must be followed by 'of <target>'.")
            _consume()  # 'of'
            target = _peek()
            if target is None or target[0] != "WORD":
                raise ValueError("MALFORMED_CONDITION::Quantified 'of' expression missing target identifier or 'them'.")
            _consume()
            t_val = target[1]
            t_low = t_val.lower()
            if t_low == "them":
                matched = list(declared_ids)
                if not matched:
                    raise ValueError("UNKNOWN_CONDITION_IDENTIFIER::Condition 'of them' has no declared selections.")
                if is_int_word and int(val) > len(matched):
                    raise ValueError(
                        f"MALFORMED_CONDITION::Quantifier '{val}' exceeds matched identifier count ({len(matched)}) for 'them'."
                    )
                referenced_ids.update(matched)
                return
            if t_val.endswith("*"):
                prefix = t_val[:-1]
                if not prefix or "*" in prefix:
                    raise ValueError(f"MALFORMED_CONDITION::Invalid wildcard pattern '{t_val}' in condition expression.")
                matched = [did for did in declared_ids if did.startswith(prefix)]
                if not matched:
                    raise ValueError(
                        f"UNKNOWN_CONDITION_IDENTIFIER::Condition wildcard '{t_val}' does not match any declared selection."
                    )
                if is_int_word and int(val) > len(matched):
                    raise ValueError(
                        f"MALFORMED_CONDITION::Quantifier '{val}' exceeds matched identifier count ({len(matched)}) for '{t_val}'."
                    )
                referenced_ids.update(matched)
                return
            raise ValueError(
                f"MALFORMED_CONDITION::Quantified 'of' target '{t_val}' must be 'them' or a wildcard pattern ending with '*'."
            )

        if low in KNOWN_CONDITION_KEYWORDS:
            raise ValueError(f"MALFORMED_CONDITION::Unexpected keyword '{val}' in condition expression.")

        if "*" in val:
            raise ValueError(f"MALFORMED_CONDITION::Wildcard '{val}' is only valid in a quantified 'of' expression.")

        if val not in declared_ids:
            raise ValueError(
                f"UNKNOWN_CONDITION_IDENTIFIER::Condition expression references unknown identifier '{val}'. "
                f"Declared selections: {sorted(declared_ids)}."
            )
        referenced_ids.add(val)

    try:
        _parse_or()
        if idx < len(tokens):
            _, extra_val = tokens[idx]
            raise ValueError(
                f"MALFORMED_CONDITION::Unexpected token '{extra_val}' in condition expression (missing operator or extra parenthesis)."
            )
    except ValueError as err:
        raw = str(err)
        code, msg = raw.split("::", 1) if "::" in raw else ("MALFORMED_CONDITION", raw)
        issues.append(
            {
                "code": code,
                "message": msg,
                "field": "condition",
                "details": {"condition": final_condition},
            }
        )
        return final_condition, issues

    # 5. Predicate coverage check (prevent silent omission of declared selections or filters)
    for did in declared_selection_ids + declared_filter_ids:
        if did not in referenced_ids:
            issues.append(
                {
                    "code": "DROPPED_PREDICATE",
                    "message": (
                        f"Declared selection '{did}' is not referenced in condition expression: '{final_condition}'. "
                        f"Compilation fails closed to prevent silent detection predicate omission."
                    ),
                    "field": did,
                    "details": {"condition": final_condition},
                }
            )

    return final_condition, issues


class DeterministicSigmaCompiler:
    """Compiles validated DetectionSpecification instances into standardized, vendor-neutral Sigma rules.

    Architecture Invariants:
    1. Deterministic: compile(spec) == compile(spec) under identical input.
    2. Zero Hallucination: Never introduces a new detection IOC/field/value not present in spec.
    3. Grounding Preserved: Every predicate mapped traces to cited evidence IDs in a compilation manifest.
    4. Fail-Closed: Unsupported operators, malformed conditions, or ungrounded predicates fail closed.
    5. No Severity Inference: Does not infer rule severity from model/spec confidence.
    6. No False Positive Guessing: Does not map generic detection limitations to falsepositives.
    """

    def __init__(
        self,
        default_author: Optional[str] = "CTI-Detection-Engineering-Pipeline",
        default_status: SigmaStatus = SigmaStatus.EXPERIMENTAL,
        validator: Optional[SigmaRuleValidator] = None,
    ) -> None:
        self.default_author = default_author
        self.default_status = default_status
        self.validator = validator or SigmaRuleValidator()

    def compile(
        self,
        spec: DetectionSpecification,
        context: Optional[DetectionGenerationContext] = None,
        options: Optional[Dict[str, Any]] = None,
    ) -> SigmaCompilationResult:
        """Deterministically compile a DetectionSpecification into a SigmaCompilationResult."""
        opts = options or {}
        spec_hash = compute_detection_spec_hash(spec)
        issues: List[SigmaCompilationIssue] = []

        # -----------------------------------------------------------------
        # 1. Validation Status & Lifecycle Policy
        # -----------------------------------------------------------------
        is_diagnostic_preview = False
        if spec.validation_status == ValidationStatus.REJECTED:
            issues.append(
                SigmaCompilationIssue(
                    code="INVALID_SPECIFICATION",
                    message="Cannot compile a REJECTED DetectionSpecification.",
                    field="validation_status",
                    details={"validation_messages": spec.validation_messages},
                )
            )
            return SigmaCompilationResult(
                status=SigmaCompilationStatus.INVALID_SPECIFICATION,
                issues=issues,
                spec_hash=spec_hash,
            )

        elif spec.validation_status == ValidationStatus.DRAFT:
            issues.append(
                SigmaCompilationIssue(
                    code="INVALID_SPECIFICATION",
                    message="Cannot compile raw DRAFT specification. Specification must be validated to VERIFIED status.",
                    field="validation_status",
                )
            )
            return SigmaCompilationResult(
                status=SigmaCompilationStatus.INVALID_SPECIFICATION,
                issues=issues,
                spec_hash=spec_hash,
            )

        elif spec.validation_status == ValidationStatus.NEEDS_REVISION:
            if opts.get("diagnostic_preview", False):
                is_diagnostic_preview = True
                issues.append(
                    SigmaCompilationIssue(
                        code="DIAGNOSTIC_PREVIEW_NOTICE",
                        message=(
                            "Rule compiled as non-authoritative diagnostic preview from NEEDS_REVISION specification. "
                            "This rule is not considered authoritative."
                        ),
                        field="validation_status",
                        details={"validation_messages": spec.validation_messages},
                    )
                )
            else:
                issues.append(
                    SigmaCompilationIssue(
                        code="INVALID_SPECIFICATION",
                        message=(
                            "Cannot compile unverified specification with validation_status='NEEDS_REVISION'. "
                            "Only VERIFIED specifications are accepted for authoritative rule generation."
                        ),
                        field="validation_status",
                        details={"validation_messages": spec.validation_messages},
                    )
                )
                return SigmaCompilationResult(
                    status=SigmaCompilationStatus.INVALID_SPECIFICATION,
                    issues=issues,
                    spec_hash=spec_hash,
                )

        # -----------------------------------------------------------------
        # 2. Mandatory Metadata Integrity
        # -----------------------------------------------------------------
        if not spec.title or not spec.title.strip():
            issues.append(
                SigmaCompilationIssue(
                    code="MISSING_MANDATORY_FIELD",
                    message="DetectionSpecification title is missing or empty.",
                    field="title",
                )
            )

        if not spec.detection_objective or not spec.detection_objective.strip():
            issues.append(
                SigmaCompilationIssue(
                    code="MISSING_MANDATORY_FIELD",
                    message="DetectionSpecification detection_objective is missing or empty.",
                    field="detection_objective",
                )
            )

        if not spec.selection_conditions:
            issues.append(
                SigmaCompilationIssue(
                    code="NO_SELECTION_CONDITIONS",
                    message="DetectionSpecification contains no selection_conditions.",
                    field="selection_conditions",
                )
            )

        if not spec.log_source or not spec.log_source.has_identifying_field():
            issues.append(
                SigmaCompilationIssue(
                    code="INVALID_LOGSOURCE",
                    message="Logsource must define at least one identifying field (category, product, service).",
                    field="log_source",
                )
            )

        cond_str = (spec.condition or "").strip()
        if not cond_str:
            issues.append(
                SigmaCompilationIssue(
                    code="EMPTY_CONDITION",
                    message="Condition expression is empty or missing.",
                    field="condition",
                )
            )

        if any(iss.code in ("MISSING_MANDATORY_FIELD", "NO_SELECTION_CONDITIONS", "INVALID_LOGSOURCE", "EMPTY_CONDITION") for iss in issues):
            return SigmaCompilationResult(
                status=SigmaCompilationStatus.INVALID_SPECIFICATION,
                issues=issues,
                spec_hash=spec_hash,
            )

        # -----------------------------------------------------------------
        # 3. ATT&CK Technique Validation and Tag Construction
        # -----------------------------------------------------------------
        tags: List[str] = []
        attack_tag_mappings: Dict[str, str] = {}
        for tech in spec.attack_techniques:
            if not ATTACK_ID_PATTERN.match(tech.attack_id):
                issues.append(
                    SigmaCompilationIssue(
                        code="INVALID_ATTACK_ID",
                        message=f"Invalid ATT&CK technique ID '{tech.attack_id}'.",
                        field="attack_techniques",
                        details={"attack_id": tech.attack_id},
                    )
                )
                continue

            tag_id = tech.attack_id.lower().strip()
            primary_tag = f"attack.{tag_id}"
            tags.append(primary_tag)
            attack_tag_mappings[tech.attack_id] = primary_tag

            if tech.subtechnique and tech.parent_technique_id:
                parent_tag = f"attack.{tech.parent_technique_id.lower().strip()}"
                tags.append(parent_tag)

        if any(iss.code == "INVALID_ATTACK_ID" for iss in issues):
            return SigmaCompilationResult(
                status=SigmaCompilationStatus.INVALID_SPECIFICATION,
                issues=issues,
                spec_hash=spec_hash,
            )

        tags = sorted(set(tags))

        # -----------------------------------------------------------------
        # 4. References Construction
        # -----------------------------------------------------------------
        references: List[str] = []
        for tech in spec.attack_techniques:
            url_part = tech.attack_id.replace(".", "/")
            references.append(f"https://attack.mitre.org/techniques/{url_part}/")

        if context and getattr(context, "ticket", None):
            src_url = getattr(context.ticket, "source_url", None)
            if src_url and isinstance(src_url, str) and src_url.strip():
                references.append(src_url.strip())

        references = sorted(set(references))

        # -----------------------------------------------------------------
        # 5. Predicate Mapping & Grounding Validation
        # -----------------------------------------------------------------
        selections_dict: Dict[str, Dict[str, Any]] = {}
        predicate_mappings: List[SigmaPredicateProvenance] = []

        all_criteria: List[Tuple[Union[DetectionSelection, DetectionFilter], str]] = [
            (sel, f"selection_conditions[{idx}]") for idx, sel in enumerate(spec.selection_conditions)
        ] + [
            (flt, f"filters[{idx}]") for idx, flt in enumerate(spec.filters)
        ]

        has_unsupported_op = False
        has_ungrounded = False

        for criterion, path in all_criteria:
            crit_id = getattr(criterion, "selection_id", None) or getattr(criterion, "filter_id", None) or ""
            op = criterion.operator

            # Check grounding
            if not criterion.evidence_ids:
                issues.append(
                    SigmaCompilationIssue(
                        code="UNGROUNDED_PREDICATE",
                        message=f"Criterion '{crit_id}' at path '{path}' cites no supporting evidence IDs.",
                        field=crit_id,
                        details={"path": path},
                    )
                )
                has_ungrounded = True

            # Check operator support
            if op not in SUPPORTED_OPERATOR_MAP:
                issues.append(
                    SigmaCompilationIssue(
                        code="UNSUPPORTED_OPERATOR",
                        message=(
                            f"Operator '{op.value}' for criterion '{crit_id}' at path '{path}' is not supported "
                            f"in vendor-neutral Sigma subset. Supported operators: "
                            f"{[o.value for o in SUPPORTED_OPERATOR_MAP.keys()]}."
                        ),
                        field=crit_id,
                        details={"operator": op.value, "path": path},
                    )
                )
                has_unsupported_op = True
                continue

            modifier = SUPPORTED_OPERATOR_MAP[op]
            field_name = criterion.field.strip()
            field_key = f"{field_name}|{modifier}" if modifier else field_name

            # Format value
            val = criterion.value
            if op == SelectionOperator.IN:
                if not isinstance(val, list):
                    issues.append(
                        SigmaCompilationIssue(
                            code="INVALID_PREDICATE_VALUE",
                            message=f"Criterion '{crit_id}' with operator 'in' must have a list value, got {type(val).__name__}.",
                            field=crit_id,
                        )
                    )
                    has_unsupported_op = True
                    continue
                criterion_dict = {field_key: list(val)}
            else:
                criterion_dict = {field_key: val}

            selections_dict[crit_id] = criterion_dict

            rationale = getattr(criterion, "rationale", None) or getattr(criterion, "reason", None)
            predicate_mappings.append(
                SigmaPredicateProvenance(
                    sigma_selection_id=crit_id,
                    field=field_name,
                    modifier=modifier,
                    value=val,
                    specification_path=path,
                    evidence_ids=list(criterion.evidence_ids),
                    rationale=rationale,
                    spec_field=criterion.field,
                    sigma_field=field_name,
                    spec_operator=criterion.operator.value if hasattr(criterion.operator, "value") else str(criterion.operator),
                    sigma_modifier=modifier,
                    spec_value=criterion.value,
                    sigma_value=val,
                )
            )

        if has_ungrounded:
            return SigmaCompilationResult(
                status=SigmaCompilationStatus.UNGROUNDED,
                issues=issues,
                spec_hash=spec_hash,
            )

        if has_unsupported_op:
            return SigmaCompilationResult(
                status=SigmaCompilationStatus.UNSUPPORTED,
                issues=issues,
                spec_hash=spec_hash,
            )

        # -----------------------------------------------------------------
        # 6. Condition Syntax & Referential Preservation
        # -----------------------------------------------------------------
        final_condition, cond_issues = validate_condition_expression_contract(
            cond_str,
            [s.selection_id for s in spec.selection_conditions],
            [f.filter_id for f in spec.filters],
        )
        for ci in cond_issues:
            issues.append(
                SigmaCompilationIssue(
                    code=ci["code"],
                    message=ci["message"],
                    field=ci["field"],
                    details=ci.get("details") or {},
                )
            )
        if any(iss.code in ("MALFORMED_CONDITION", "UNKNOWN_CONDITION_IDENTIFIER") for iss in issues):
            return SigmaCompilationResult(
                status=SigmaCompilationStatus.INVALID_SPECIFICATION,
                issues=issues,
                spec_hash=spec_hash,
            )

        if any(iss.code == "DROPPED_PREDICATE" for iss in issues):
            return SigmaCompilationResult(
                status=SigmaCompilationStatus.UNSUPPORTED,
                issues=issues,
                spec_hash=spec_hash,
            )

        # -----------------------------------------------------------------
        # 7. Authoritative Severity & Level Policy (Strict Provenance)
        # -----------------------------------------------------------------
        level: Optional[SigmaLevel] = None
        if context and getattr(context, "ticket", None):
            # Authoritative mapping strictly from upstream ticket severity
            ticket_sev = getattr(context.ticket, "severity", None)
            if ticket_sev:
                sev_raw = (ticket_sev.value if hasattr(ticket_sev, "value") else str(ticket_sev)).lower().strip()
                sev_map = {
                    "critical": SigmaLevel.CRITICAL,
                    "high": SigmaLevel.HIGH,
                    "medium": SigmaLevel.MEDIUM,
                    "low": SigmaLevel.LOW,
                    "info": SigmaLevel.INFORMATIONAL,
                    "informational": SigmaLevel.INFORMATIONAL,
                }
                level = sev_map.get(sev_raw)
        # NOTE: Level comes ONLY from trusted upstream context.ticket.severity.
        # If ticket severity is absent, level is omitted (None).
        # Compiler options cannot inject manual semantic severity overrides.

        # -----------------------------------------------------------------
        # 8. Deterministic Identifiers & Dates
        # -----------------------------------------------------------------
        # Deterministic UUIDv5 based on DNS namespace and specification identity
        identity_seed = f"{spec.ticket_id}:{spec.evidence_bundle_id}:{spec_hash}"
        rule_id = str(uuid.uuid5(uuid.NAMESPACE_DNS, identity_seed))

        # Deterministic date extraction (YYYY-MM-DD) if authoritatively present
        rule_date: Optional[str] = None
        if spec.generated_at and len(spec.generated_at) >= 10:
            date_candidate = spec.generated_at[:10]
            if re.match(r"^\d{4}-\d{2}-\d{2}$", date_candidate):
                rule_date = date_candidate
        # NOTE: If generated_at is absent, date is omitted (None). No hard-coded fallback.

        # -----------------------------------------------------------------
        # 9. False Positives Policy (Strict Provenance Closure)
        # -----------------------------------------------------------------
        # The current DetectionSpecification schema has no dedicated grounded benign
        # false-positive field, and limitations describe detection blind spots / evasions.
        # Therefore, falsepositives is strictly omitted from the Sigma rule.
        # Compiler options cannot inject ungrounded semantic text.
        falsepositives: Optional[List[str]] = None

        # -----------------------------------------------------------------
        # 10. Rule & Manifest Assembly
        # -----------------------------------------------------------------
        logsource = SigmaLogSource(
            category=spec.log_source.category,
            product=spec.log_source.product,
            service=spec.log_source.service,
        )

        detection = SigmaDetection(
            selections=selections_dict,
            condition=final_condition,
        )

        rule_status = self.default_status
        if is_diagnostic_preview:
            rule_status = SigmaStatus.TEST

        rule = SigmaRule(
            title=spec.title.strip(),
            id=rule_id,
            status=rule_status,
            description=spec.detection_objective.strip(),
            references=references,
            author=opts.get("author", self.default_author),
            date=rule_date,
            tags=tags,
            logsource=logsource,
            detection=detection,
            falsepositives=falsepositives,
            level=level,
        )

        manifest = SigmaCompilationManifest(
            rule_id=rule_id,
            ticket_id=spec.ticket_id,
            evidence_bundle_id=spec.evidence_bundle_id,
            spec_hash=spec_hash,
            predicate_mappings=predicate_mappings,
            attack_tag_mappings=attack_tag_mappings,
            logsource_mapping=logsource.to_dict(),
            limitations=list(spec.limitations),
            diagnostic_preview=is_diagnostic_preview,
            compiled_at=spec.generated_at,
            spec_sha256=spec_hash,
            condition_mapping={
                "spec_condition": spec.condition,
                "sigma_condition": final_condition,
            },
            compiler_version="v1.0.0-deterministic",
        )

        # -----------------------------------------------------------------
        # 11. Serialization & Invariant Verification
        # -----------------------------------------------------------------
        yaml_str = serialize_sigma_rule(rule)
        rule_hash = compute_sigma_rule_hash(yaml_str)
        manifest.yaml_hash = rule_hash
        manifest.yaml_sha256 = rule_hash

        valid_all, validation_msgs = self.validator.validate_all(
            spec=spec,
            rule=rule,
            yaml_str=yaml_str,
            manifest=manifest,
        )

        if not valid_all:
            for vmsg in validation_msgs:
                issues.append(
                    SigmaCompilationIssue(
                        code="COMPILATION_VALIDATION_FAILURE",
                        message=vmsg,
                    )
                )
            return SigmaCompilationResult(
                status=SigmaCompilationStatus.INVALID_SPECIFICATION,
                issues=issues,
                spec_hash=spec_hash,
            )

        return SigmaCompilationResult(
            status=SigmaCompilationStatus.COMPILED,
            rule=rule,
            yaml_rule=yaml_str,
            manifest=manifest,
            issues=issues,
            spec_hash=spec_hash,
            rule_hash=rule_hash,
        )
