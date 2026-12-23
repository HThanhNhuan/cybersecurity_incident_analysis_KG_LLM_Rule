"""Adapter for Official pySigma Parser, Condition AST, and Core Validators."""

from dataclasses import dataclass, field
import importlib.metadata
from typing import Any, Dict, List, Optional, Set, Tuple

from backend.rule_validation.sigma_validation_models import (
    ConditionValidationSummary,
    ExternalValidationIssue,
    ValidationDimension,
    ValidationStatusLevel,
)


def _collect_ast_identifiers(node: Any, seen: Optional[Set[str]] = None) -> List[str]:
    """Recursively collect selection/filter identifiers referenced by condition AST."""
    if seen is None:
        seen = set()

    # Check direct identifier attribute
    ident = getattr(node, "identifier", None)
    if ident and isinstance(ident, str):
        seen.add(ident)

    # Walk up parent chain to discover parent ConditionIdentifier or SigmaDetection
    parent = getattr(node, "parent", None)
    while parent is not None:
        p_ident = getattr(parent, "identifier", None)
        if p_ident and isinstance(p_ident, str):
            seen.add(p_ident)
        parent = getattr(parent, "parent", None)

    # Recurse into child arguments
    if hasattr(node, "args") and isinstance(node.args, (list, tuple)):
        for arg in node.args:
            _collect_ast_identifiers(arg, seen)

    return sorted(seen)


@dataclass
class PySigmaAnalysisResult:
    """Internal analysis carrier from pySigma parser and validator execution."""
    pysigma_parse_status: ValidationStatusLevel
    condition_validation_status: ValidationStatusLevel
    core_validator_status: ValidationStatusLevel
    parsed_rules: List[Any] = field(default_factory=list)
    condition_summary: Optional[ConditionValidationSummary] = None
    issues: List[ExternalValidationIssue] = field(default_factory=list)
    errors: List[ExternalValidationIssue] = field(default_factory=list)
    warnings: List[ExternalValidationIssue] = field(default_factory=list)


class PySigmaAdapter:
    """Encapsulates official pySigma collection parsing, condition AST evaluation, and rule validation."""

    def __init__(self):
        self._tool_available: bool = False
        self._parser_version: str = "Unknown"
        self._validator_version: str = "Unknown"
        self._rule_validator = None
        self._loaded_validators_count: int = 0
        self._loaded_validator_names: List[str] = []
        self._init_error: Optional[str] = None
        self._initialize()

    def _initialize(self) -> None:
        try:
            import sigma
            import sigma.collection
            import sigma.validation
            import sigma.plugins
            from sigma.plugins import InstalledSigmaPlugins
            from sigma.validation import SigmaValidator

            try:
                self._parser_version = importlib.metadata.version("pySigma")
            except Exception:
                self._parser_version = getattr(sigma, "__version__", "1.5.x")

            try:
                self._validator_version = importlib.metadata.version("sigma-cli")
            except Exception:
                self._validator_version = self._parser_version

            plugins = InstalledSigmaPlugins.autodiscover()
            validators_dict = plugins.validators
            self._loaded_validators_count = len(validators_dict)
            self._loaded_validator_names = sorted(validators_dict.keys())
            self._rule_validator = SigmaValidator(list(validators_dict.values()))
            self._tool_available = True
        except Exception as e:
            self._tool_available = False
            self._init_error = f"Failed to initialize pySigma environment: {str(e)}"

    @property
    def is_available(self) -> bool:
        return self._tool_available

    @property
    def parser_version(self) -> str:
        return self._parser_version

    @property
    def validator_version(self) -> str:
        return self._validator_version

    @property
    def loaded_validators_count(self) -> int:
        return self._loaded_validators_count

    @property
    def loaded_validator_names(self) -> List[str]:
        return list(self._loaded_validator_names)

    def analyze_yaml(self, yaml_content: str) -> PySigmaAnalysisResult:
        """Parse YAML via pySigma, evaluate condition AST, and execute core validators."""
        if not self._tool_available:
            issue = ExternalValidationIssue(
                severity="error",
                issue_type="ToolUnavailableError",
                message=self._init_error or "pySigma toolchain is unavailable in environment.",
                dimension=ValidationDimension.PYSIGMA_PARSE,
                field_path=None,
                source_tool="pySigma",
            )
            return PySigmaAnalysisResult(
                pysigma_parse_status=ValidationStatusLevel.TOOL_UNAVAILABLE,
                condition_validation_status=ValidationStatusLevel.TOOL_UNAVAILABLE,
                core_validator_status=ValidationStatusLevel.TOOL_UNAVAILABLE,
                issues=[issue],
                errors=[issue],
            )

        from sigma.collection import SigmaCollection
        from sigma.rule import SigmaRule
        from sigma.exceptions import SigmaError, SigmaConditionError

        errors: List[ExternalValidationIssue] = []
        warnings: List[ExternalValidationIssue] = []
        parsed_rules: List[Any] = []
        condition_summary: Optional[ConditionValidationSummary] = None

        # 1. Parse SigmaCollection
        try:
            collection = SigmaCollection.from_yaml(yaml_content)
            parsed_rules = list(collection.rules)
        except Exception as e:
            issue = ExternalValidationIssue(
                severity="error",
                issue_type=type(e).__name__,
                message=str(e),
                dimension=ValidationDimension.PYSIGMA_PARSE,
                field_path="detection",
                source_tool=f"pySigma {self._parser_version}",
            )
            errors.append(issue)
            return PySigmaAnalysisResult(
                pysigma_parse_status=ValidationStatusLevel.FAIL,
                condition_validation_status=ValidationStatusLevel.FAIL,
                core_validator_status=ValidationStatusLevel.FAIL,
                errors=errors,
                issues=errors,
            )

        if not parsed_rules:
            issue = ExternalValidationIssue(
                severity="error",
                issue_type="EmptySigmaCollectionError",
                message="pySigma parsed 0 rules from provided YAML content.",
                dimension=ValidationDimension.PYSIGMA_PARSE,
                field_path=None,
                source_tool=f"pySigma {self._parser_version}",
            )
            errors.append(issue)
            return PySigmaAnalysisResult(
                pysigma_parse_status=ValidationStatusLevel.FAIL,
                condition_validation_status=ValidationStatusLevel.FAIL,
                core_validator_status=ValidationStatusLevel.FAIL,
                errors=errors,
                issues=errors,
            )

        # 2. Inspect rule errors accumulated during loading
        rule = parsed_rules[0]
        if hasattr(rule, "errors") and rule.errors:
            for r_err in rule.errors:
                errors.append(
                    ExternalValidationIssue(
                        severity="error",
                        issue_type=type(r_err).__name__,
                        message=str(r_err),
                        dimension=ValidationDimension.PYSIGMA_PARSE,
                        field_path=None,
                        source_tool=f"pySigma {self._parser_version}",
                    )
                )

        # 3. Condition AST parsing
        cond_status = ValidationStatusLevel.PASS
        if hasattr(rule, "detection") and hasattr(rule.detection, "parsed_condition"):
            raw_cond_str = ""
            try:
                for cond_obj in rule.detection.parsed_condition:
                    raw_cond_str = getattr(cond_obj, "condition", str(cond_obj))
                    ast_node = cond_obj.parse()
                    referenced_ids = _collect_ast_identifiers(ast_node)
                    condition_summary = ConditionValidationSummary(
                        condition_raw=raw_cond_str,
                        ast_node_type=type(ast_node).__name__,
                        referenced_identifiers=referenced_ids,
                        parsed_successfully=True,
                        ast_repr=str(ast_node)[:300],
                        error=None,
                    )
            except Exception as e:
                cond_status = ValidationStatusLevel.FAIL
                condition_summary = ConditionValidationSummary(
                    condition_raw=raw_cond_str,
                    ast_node_type=None,
                    referenced_identifiers=[],
                    parsed_successfully=False,
                    ast_repr=None,
                    error=str(e),
                )
                errors.append(
                    ExternalValidationIssue(
                        severity="error",
                        issue_type=type(e).__name__,
                        message=f"Condition AST parse error: {str(e)}",
                        dimension=ValidationDimension.CONDITION_AST,
                        field_path="detection/condition",
                        source_tool=f"pySigma {self._parser_version}",
                    )
                )

        # 4. Core Validators Execution
        core_val_status = ValidationStatusLevel.PASS
        if self._rule_validator is not None and isinstance(rule, SigmaRule):
            try:
                val_issues = list(self._rule_validator.validate_rule(rule))
                for vi in val_issues:
                    # Native Severity Semantics Policy:
                    # pySigma 1.5.1 defines SigmaValidationIssueSeverity with LOW, MEDIUM, HIGH.
                    # In official sigma-cli, check commands default to --pass-on-issues, treating
                    # these rules as advisory linter/quality checks rather than fatal syntax blockers.
                    # Hard syntax and structure errors are raised as Python exceptions during collection parsing.
                    # If an issue exposes an explicit fatal/error level ('error', 'fatal', 'critical'), map to FAIL.
                    # Standard pySigma linter issues (low, medium, high) map to WARNING.
                    native_severity = getattr(vi, "severity", None)
                    native_sev_str = (
                        native_severity.name.lower()
                        if hasattr(native_severity, "name")
                        else str(native_severity).lower()
                    )

                    if native_sev_str in ("fatal", "error", "critical"):
                        issue_sev = "error"
                    else:
                        issue_sev = "warning"

                    msg = getattr(vi, "description", None)
                    if not msg:
                        try:
                            msg = str(vi)
                        except Exception:
                            msg = vi.__class__.__name__

                    target_issue = ExternalValidationIssue(
                        severity=issue_sev,
                        issue_type=vi.__class__.__name__,
                        message=str(msg),
                        dimension=ValidationDimension.SCHEMA_VALIDATION,
                        field_path="detection",
                        source_tool="pySigma-CoreValidators",
                    )
                    if issue_sev == "error":
                        errors.append(target_issue)
                        core_val_status = ValidationStatusLevel.FAIL
                    else:
                        warnings.append(target_issue)
                        if core_val_status != ValidationStatusLevel.FAIL:
                            core_val_status = ValidationStatusLevel.WARNING
            except Exception as e:
                errors.append(
                    ExternalValidationIssue(
                        severity="error",
                        issue_type=type(e).__name__,
                        message=f"pySigma validator execution failure: {str(e)}",
                        dimension=ValidationDimension.SCHEMA_VALIDATION,
                        field_path=None,
                        source_tool="pySigma-CoreValidators",
                    )
                )
                core_val_status = ValidationStatusLevel.FAIL

        parse_status = ValidationStatusLevel.FAIL if errors else ValidationStatusLevel.PASS
        all_issues = errors + warnings

        return PySigmaAnalysisResult(
            pysigma_parse_status=parse_status,
            condition_validation_status=cond_status,
            core_validator_status=core_val_status,
            parsed_rules=parsed_rules,
            condition_summary=condition_summary,
            issues=all_issues,
            errors=errors,
            warnings=warnings,
        )

