"""Typed Domain Models for External Sigma Conformance Validation (Phase RULE-2)."""

from datetime import datetime, timezone
from enum import Enum
import hashlib
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, ConfigDict, Field


class ValidationStatusLevel(str, Enum):
    """Evaluation status for external Sigma conformance verification."""
    PASS = "PASS"
    WARNING = "WARNING"
    FAIL = "FAIL"
    TOOL_UNAVAILABLE = "TOOL_UNAVAILABLE"


class ValidationDimension(str, Enum):
    """Evaluation dimensions in RULE-2 verification pipeline."""
    YAML_PARSE = "yaml_parse"
    PYSIGMA_PARSE = "pysigma_parse"
    SCHEMA_VALIDATION = "schema_validation"
    CONDITION_AST = "condition_ast"
    SEMANTIC_PRESERVATION = "semantic_preservation"


class ExternalValidationIssue(BaseModel):
    """Detailed structural or semantic issue emitted by external tooling."""
    model_config = ConfigDict(extra="forbid")

    severity: str = Field(..., description="Issue severity: error, warning, info.")
    issue_type: str = Field(..., description="Exception class or validator name.")
    message: str = Field(..., description="Human-readable issue description.")
    dimension: ValidationDimension = Field(..., description="Evaluation dimension where issue occurred.")
    field_path: Optional[str] = Field(default=None, description="Path within YAML/schema if applicable.")
    source_tool: str = Field(..., description="External tool that raised the issue (e.g. pySigma, jsonschema).")


class ConditionValidationSummary(BaseModel):
    """AST structure and identifier analysis for the rule condition."""
    model_config = ConfigDict(extra="forbid")

    condition_raw: str = Field(..., description="Original raw condition string.")
    ast_node_type: Optional[str] = Field(default=None, description="Root condition AST node type (e.g. ConditionAND).")
    referenced_identifiers: List[str] = Field(default_factory=list, description="Identifiers referenced by condition AST.")
    parsed_successfully: bool = Field(default=False, description="True if external parser produced valid AST.")
    ast_repr: Optional[str] = Field(default=None, description="Truncated/clean string representation of AST.")
    error: Optional[str] = Field(default=None, description="Parser error message if condition failed.")


class SemanticPreservationCheck(BaseModel):
    """Verification that external parsing preserves all semantic elements without loss."""
    model_config = ConfigDict(extra="forbid")

    title_preserved: bool = Field(default=True)
    id_preserved: bool = Field(default=True)
    logsource_preserved: bool = Field(default=True)
    selections_preserved: bool = Field(default=True)
    modifiers_preserved: bool = Field(default=True)
    values_preserved: bool = Field(default=True)
    condition_preserved: bool = Field(default=True)
    tags_preserved: bool = Field(default=True)
    discrepancies: List[str] = Field(default_factory=list)
    all_preserved: bool = Field(default=True)


class ExternalSigmaValidationResult(BaseModel):
    """Comprehensive typed result from external Sigma conformance validation."""
    model_config = ConfigDict(extra="forbid")

    rule_id: Optional[str] = Field(default=None, description="UUIDv5 string identifier of the rule.")
    rule_hash: str = Field(..., description="SHA-256 hash of the input Sigma YAML.")
    source_path: Optional[str] = Field(default=None, description="File path if loaded from disk.")
    overall_status: ValidationStatusLevel = Field(..., description="Overall validation status: PASS, WARNING, FAIL, TOOL_UNAVAILABLE.")
    yaml_parse_status: ValidationStatusLevel = Field(..., description="YAML syntax parse status.")
    pysigma_parse_status: ValidationStatusLevel = Field(..., description="Official pySigma parse status.")
    schema_validation_status: ValidationStatusLevel = Field(..., description="Official SigmaHQ JSON schema & core rules status.")
    condition_validation_status: ValidationStatusLevel = Field(..., description="Condition syntax and AST parse status.")
    semantic_preservation_status: ValidationStatusLevel = Field(..., description="Semantic round-trip preservation status.")
    parser_name: str = Field(default="pySigma", description="Name of external parsing framework.")
    parser_version: str = Field(..., description="Installed version of external parser.")
    validator_name: str = Field(default="SigmaHQ-Schema + pySigma-CoreValidators", description="Name of external validator engine.")
    validator_version: str = Field(..., description="Installed version of validator toolchain.")
    parsed_rule_count: int = Field(default=0, description="Number of rules successfully parsed.")
    condition_summary: Optional[ConditionValidationSummary] = Field(default=None, description="Detailed condition AST analysis.")
    semantic_preservation: Optional[SemanticPreservationCheck] = Field(default=None, description="Preservation analysis results.")
    timing_breakdown_ms: Optional[Dict[str, Any]] = Field(default=None, description="Actual measured high-resolution execution timings.")
    toolchain_versions: Optional[Dict[str, Any]] = Field(default=None, description="Verified distribution versions from importlib.metadata.")
    errors: List[ExternalValidationIssue] = Field(default_factory=list, description="Fatal errors blocking conformance.")
    warnings: List[ExternalValidationIssue] = Field(default_factory=list, description="Non-fatal warnings or style suggestions.")
    checked_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat(), description="ISO timestamp of evaluation.")

    def to_summary_dict(self) -> Dict[str, Any]:
        """Return clean summary representation for experiment logging."""
        return {
            "rule_id": self.rule_id,
            "rule_hash": self.rule_hash,
            "overall_status": self.overall_status.value,
            "yaml_parse_status": self.yaml_parse_status.value,
            "pysigma_parse_status": self.pysigma_parse_status.value,
            "schema_validation_status": self.schema_validation_status.value,
            "condition_validation_status": self.condition_validation_status.value,
            "semantic_preservation_status": self.semantic_preservation_status.value,
            "errors_count": len(self.errors),
            "warnings_count": len(self.warnings),
            "parser": f"{self.parser_name} {self.parser_version}",
            "validator": f"{self.validator_name} {self.validator_version}",
        }

