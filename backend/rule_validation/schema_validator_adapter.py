"""Adapter for Official SigmaHQ JSON Schema Validation."""

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from backend.rule_validation.sigma_validation_models import (
    ExternalValidationIssue,
    ValidationDimension,
    ValidationStatusLevel,
)

SCHEMA_PATH = Path(__file__).parent / "schemas" / "sigma-detection-rule-schema.json"


class SigmaSchemaValidatorAdapter:
    """Validates raw Sigma dictionary data against official SigmaHQ JSON Schema."""

    def __init__(self, schema_path: Optional[Path] = None):
        self.schema_path = schema_path or SCHEMA_PATH
        self._validator = None
        self._schema_title: str = "Unknown"
        self._schema_version: str = "2.0.0"
        self._schema_sha256: str = ""
        self._source_repository: str = "https://github.com/SigmaHQ/sigma-specification"
        self._source_file_path: str = "json-schema/sigma-detection-rule-schema.json"
        self._source_commit: str = "unpinned_bundled_snapshot_as_of_2026-10-17"
        self._tool_available: bool = False
        self._init_error: Optional[str] = None
        self._initialize()

    def _initialize(self) -> None:
        try:
            import jsonschema  # noqa: F401
        except ImportError:
            self._tool_available = False
            self._init_error = "jsonschema package is not installed."
            return

        if not self.schema_path.is_file():
            self._tool_available = False
            self._init_error = f"Schema file not found at {self.schema_path}"
            return

        try:
            schema_bytes = self.schema_path.read_bytes()
            import hashlib
            self._schema_sha256 = hashlib.sha256(schema_bytes).hexdigest()
            schema_data = json.loads(schema_bytes.decode("utf-8"))
            self._schema_title = schema_data.get("title", "SigmaHQ Detection Rule Schema")
            format_checker = None
            if hasattr(jsonschema.Draft202012Validator, "FORMAT_CHECKER"):
                format_checker = jsonschema.Draft202012Validator.FORMAT_CHECKER
            self._validator = jsonschema.Draft202012Validator(schema_data, format_checker=format_checker)
            self._tool_available = True
        except Exception as e:
            self._tool_available = False
            self._init_error = f"Failed to initialize JSON schema validator: {str(e)}"

    @property
    def is_available(self) -> bool:
        return self._tool_available

    @property
    def schema_title(self) -> str:
        return self._schema_title

    @property
    def schema_version(self) -> str:
        return self._schema_version

    @property
    def schema_sha256(self) -> str:
        return self._schema_sha256

    @property
    def source_repository(self) -> str:
        return self._source_repository

    @property
    def source_file_path(self) -> str:
        return self._source_file_path

    @property
    def source_commit(self) -> str:
        return self._source_commit

    def validate(self, rule_dict: Dict[str, Any]) -> Tuple[ValidationStatusLevel, List[ExternalValidationIssue]]:
        """Validate rule dictionary against official SigmaHQ JSON schema."""
        if not self._tool_available or self._validator is None:
            issue = ExternalValidationIssue(
                severity="error",
                issue_type="ToolUnavailableError",
                message=self._init_error or "JSON schema validator is unavailable",
                dimension=ValidationDimension.SCHEMA_VALIDATION,
                field_path=None,
                source_tool="SigmaHQ-JSONSchema",
            )
            return ValidationStatusLevel.TOOL_UNAVAILABLE, [issue]

        issues: List[ExternalValidationIssue] = []
        try:
            errors = list(self._validator.iter_errors(rule_dict))
            for err in errors:
                field_path = "/".join(str(p) for p in err.path) if err.path else None
                issues.append(
                    ExternalValidationIssue(
                        severity="error",
                        issue_type="JsonSchemaValidationError",
                        message=err.message,
                        dimension=ValidationDimension.SCHEMA_VALIDATION,
                        field_path=field_path,
                        source_tool=self._schema_title,
                    )
                )
        except Exception as e:
            issues.append(
                ExternalValidationIssue(
                    severity="error",
                    issue_type=type(e).__name__,
                    message=f"Schema validation execution error: {str(e)}",
                    dimension=ValidationDimension.SCHEMA_VALIDATION,
                    field_path=None,
                    source_tool=self._schema_title,
                )
            )

        status = ValidationStatusLevel.FAIL if issues else ValidationStatusLevel.PASS
        return status, issues

