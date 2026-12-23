"""Validation Runner and Experiment Artifact Generator for Phase RULE-2."""

import importlib.metadata
import json
from pathlib import Path
import platform
import subprocess
import sys
from typing import Any, Dict, List, Optional, Tuple

import yaml

from backend.rule_validation.external_sigma_validator import ExternalSigmaValidator
from backend.rule_validation.sigma_validation_models import (
    ExternalSigmaValidationResult,
    ValidationStatusLevel,
)

BASE_DIR = Path(__file__).resolve().parent.parent.parent
OUTPUTS_DIR = BASE_DIR / "outputs" / "rule_validation"
RULE1_EXAMPLES_DIR = BASE_DIR / "outputs" / "rule_generation" / "examples"


NEGATIVE_CONTROLS: Dict[str, Dict[str, Any]] = {
    "nc_01_missing_detection": {
        "description": "Rule lacks mandatory detection block entirely.",
        "expected_failure_dimension": "pysigma_parse / schema_validation",
        "yaml": """
title: Test Missing Detection
id: 11111111-1111-1111-1111-111111111111
status: experimental
logsource:
  category: process_creation
  product: windows
""".strip(),
    },
    "nc_02_malformed_yaml": {
        "description": "Rule has invalid YAML syntax with unclosed quote.",
        "expected_failure_dimension": "yaml_parse",
        "yaml": """
title: "Malformed YAML Unclosed
id: 11111111-1111-1111-1111-111111111111
status: experimental
""".strip(),
    },
    "nc_03_unknown_condition_reference": {
        "description": "Condition references an undeclared selection ID.",
        "expected_failure_dimension": "condition_ast",
        "yaml": """
title: Unknown Condition Identifier
id: 11111111-1111-1111-1111-111111111111
status: experimental
logsource:
  category: process_creation
  product: windows
detection:
  sel_image:
    Image|endswith: powershell.exe
  condition: sel_image and sel_undeclared
""".strip(),
    },
    "nc_04_malformed_condition_syntax": {
        "description": "Condition contains consecutive binary operators (and and).",
        "expected_failure_dimension": "condition_ast",
        "yaml": """
title: Malformed Condition Syntax
id: 11111111-1111-1111-1111-111111111111
status: experimental
logsource:
  category: process_creation
  product: windows
detection:
  sel_a:
    Image: test.exe
  condition: sel_a and and
""".strip(),
    },
    "nc_05_invalid_modifier": {
        "description": "Selection uses unknown modifier.",
        "expected_failure_dimension": "pysigma_parse",
        "yaml": """
title: Invalid Modifier
id: 11111111-1111-1111-1111-111111111111
status: experimental
logsource:
  category: process_creation
  product: windows
detection:
  sel_a:
    Image|bogusmodifier: test.exe
  condition: sel_a
""".strip(),
    },
    "nc_06_invalid_status_enum": {
        "description": "Top-level status is not a valid Sigma lifecycle enum.",
        "expected_failure_dimension": "schema_validation",
        "yaml": """
title: Invalid Status Enum
id: 11111111-1111-1111-1111-111111111111
status: not_a_real_status
logsource:
  category: process_creation
  product: windows
detection:
  sel_a:
    Image: test.exe
  condition: sel_a
""".strip(),
    },
    "nc_07_invalid_uuid_format": {
        "description": "ID does not follow standard UUID format.",
        "expected_failure_dimension": "schema_validation",
        "yaml": """
title: Invalid UUID Format
id: not-a-valid-uuid-string
status: experimental
logsource:
  category: process_creation
  product: windows
detection:
  sel_a:
    Image: test.exe
  condition: sel_a
""".strip(),
    },
    "nc_08_dangling_detection_selection": {
        "description": "Declared detection selection is never referenced in condition.",
        "expected_failure_dimension": "schema_validation / core_validators",
        "yaml": """
title: Dangling Detection Selection
id: 11111111-1111-1111-1111-111111111111
status: experimental
logsource:
  category: process_creation
  product: windows
detection:
  sel_active:
    Image: test.exe
  sel_dangling:
    CommandLine: unused
  condition: sel_active
""".strip(),
    },
}


class SigmaValidationExperimentRunner:
    """Orchestrates comprehensive RULE-2 experiment evaluation and artifact persistence."""

    def __init__(self, outputs_dir: Optional[Path] = None, validator: Optional[ExternalSigmaValidator] = None):
        self.outputs_dir = outputs_dir or OUTPUTS_DIR
        self.validator = validator or ExternalSigmaValidator()

    def gather_environment_info(self) -> Dict[str, Any]:
        """Collect verifiable platform and dependency versions for reproducibility."""
        def get_pkg_version(name: str) -> str:
            try:
                return importlib.metadata.version(name)
            except Exception:
                return "Not installed"

        schema_adapter = self.validator.schema_validator
        pysigma_adapter = self.validator.pysigma_adapter

        return {
            "platform": platform.platform(),
            "python_version": sys.version,
            "pySigma_version": get_pkg_version("pySigma"),
            "sigma_cli_version": get_pkg_version("sigma-cli"),
            "validator_engine": {
                "engine_name": "pySigma.validation.SigmaValidator",
                "loaded_validator_classes_count": pysigma_adapter.loaded_validators_count,
                "loaded_validator_classes": pysigma_adapter.loaded_validator_names,
                "validator_source_package": "pySigma",
            },
            "schema_provenance": {
                "schema_title": schema_adapter.schema_title,
                "schema_specification_version": schema_adapter.schema_version,
                "bundled_schema_sha256": schema_adapter.schema_sha256,
                "source_repository": schema_adapter.source_repository,
                "source_file_path": schema_adapter.source_file_path,
                "source_commit": schema_adapter.source_commit,
            },
            "jsonschema_version": get_pkg_version("jsonschema"),
            "pyyaml_version": get_pkg_version("pyyaml"),
            "pyparsing_version": get_pkg_version("pyparsing"),
            "click_version": get_pkg_version("click"),
        }

    def run_all(self) -> Dict[str, Any]:
        """Execute complete evaluation over positive cases and negative controls."""
        self.outputs_dir.mkdir(parents=True, exist_ok=True)

        # 1. Environment Info
        env_info = self.gather_environment_info()
        env_file = self.outputs_dir / "environment.json"
        env_file.write_text(json.dumps(env_info, indent=2), encoding="utf-8")

        # Helper: Determine if a validation result represents an external tool execution error
        def is_tool_error(res: ExternalSigmaValidationResult) -> bool:
            if res.overall_status == ValidationStatusLevel.TOOL_UNAVAILABLE:
                return True
            for err in res.errors:
                if err.issue_type in ("ToolUnavailableError", "AdapterInitializationError", "ToolExecutionCrashError"):
                    return True
                msg = err.message.lower()
                if "tool unavailable" in msg or "failed to initialize" in msg or "execution failure" in msg:
                    return True
            return False

        # 2. Evaluate RULE-1 Positive Cases
        positive_results: Dict[str, ExternalSigmaValidationResult] = {}
        cases_dir = self.outputs_dir / "cases"
        cases_dir.mkdir(parents=True, exist_ok=True)

        case_folders = [
            "case_01_powershell_encoded",
            "case_02_scheduled_task",
            "case_03_c2_network_connection",
        ]

        for case_name in case_folders:
            rule_file = RULE1_EXAMPLES_DIR / case_name / "sigma_rule.yml"
            if rule_file.is_file():
                result = self.validator.validate_file(rule_file)
                positive_results[case_name] = result

                # Save individual case artifact
                case_out_dir = cases_dir / case_name
                case_out_dir.mkdir(parents=True, exist_ok=True)
                case_out_file = case_out_dir / "external_validation.json"
                case_out_file.write_text(
                    json.dumps(result.model_dump(), indent=2), encoding="utf-8"
                )

        # 3. Evaluate Negative Controls
        nc_dir = self.outputs_dir / "negative_controls"
        nc_dir.mkdir(parents=True, exist_ok=True)
        nc_results: Dict[str, Dict[str, Any]] = {}
        nc_raw_results: Dict[str, ExternalSigmaValidationResult] = {}

        for nc_name, nc_info in NEGATIVE_CONTROLS.items():
            result = self.validator.validate_yaml(nc_info["yaml"])
            nc_raw_results[nc_name] = result

            is_hard_fail = (result.overall_status == ValidationStatusLevel.FAIL)
            is_warning = (result.overall_status == ValidationStatusLevel.WARNING)
            is_nonpass = is_hard_fail or is_warning

            nc_results[nc_name] = {
                "description": nc_info["description"],
                "expected_failure_dimension": nc_info["expected_failure_dimension"],
                "overall_status": result.overall_status.value,
                "is_hard_failure": is_hard_fail,
                "is_flagged_as_warning": is_warning,
                "is_flagged_nonpass": is_nonpass,
                "errors_count": len(result.errors),
                "warnings_count": len(result.warnings),
                "error_messages": [e.message for e in result.errors],
                "warning_messages": [w.message for w in result.warnings],
            }

        nc_summary_file = nc_dir / "negative_controls_summary.json"
        nc_summary_file.write_text(json.dumps(nc_results, indent=2), encoding="utf-8")

        # 4. Calculate Objective Metrics
        total_positive = len(positive_results)
        pos_parse_passes = sum(
            1 for r in positive_results.values() if r.pysigma_parse_status == ValidationStatusLevel.PASS
        )
        pos_schema_passes = sum(
            1 for r in positive_results.values() if r.schema_validation_status == ValidationStatusLevel.PASS
        )
        pos_cond_passes = sum(
            1 for r in positive_results.values() if r.condition_validation_status == ValidationStatusLevel.PASS
        )
        pos_semantic_passes = sum(
            1 for r in positive_results.values() if r.semantic_preservation_status == ValidationStatusLevel.PASS
        )
        pos_overall_passes = sum(
            1 for r in positive_results.values() if r.overall_status == ValidationStatusLevel.PASS
        )

        total_nc = len(nc_results)
        nc_hard_failures = sum(1 for r in nc_results.values() if r["is_hard_failure"])
        nc_warnings = sum(1 for r in nc_results.values() if r["is_flagged_as_warning"])
        nc_nonpass_total = sum(1 for r in nc_results.values() if r["is_flagged_nonpass"])

        # Tool Error Rate Calculation (In-Process Evaluations)
        all_eval_results = list(positive_results.values()) + list(nc_raw_results.values())
        total_eval_runs = len(all_eval_results)
        tool_error_runs = sum(1 for r in all_eval_results if is_tool_error(r))
        tool_error_rate = (tool_error_runs / total_eval_runs) if total_eval_runs > 0 else 0.0

        # Standalone sigma-cli Execution (Separately Checked Subprocess Validation)
        sigma_bin = Path(sys.executable).parent / "sigma.exe"
        if not sigma_bin.is_file():
            sigma_bin = Path(sys.executable).parent / "sigma"

        sigma_cli_checked = 0
        sigma_cli_failures = 0
        sigma_cli_execution_status = "SKIPPED_NOT_FOUND"
        sigma_cli_details: Dict[str, Any] = {}

        if sigma_bin.is_file():
            sigma_cli_execution_status = "PASS"
            for case_name in case_folders:
                rule_file = RULE1_EXAMPLES_DIR / case_name / "sigma_rule.yml"
                if rule_file.is_file():
                    sigma_cli_checked += 1
                    proc = subprocess.run(
                        [str(sigma_bin), "check", str(rule_file)],
                        capture_output=True,
                        text=True,
                    )
                    has_error = (proc.returncode != 0) or (
                        "Found 0 errors, 0 condition errors and 0 issues." not in proc.stdout
                    )
                    if has_error:
                        sigma_cli_failures += 1
                        sigma_cli_execution_status = "FAIL"
                    sigma_cli_details[case_name] = {
                        "returncode": proc.returncode,
                        "success": not has_error,
                        "stdout": proc.stdout.strip(),
                        "stderr": proc.stderr.strip(),
                    }

        # RULE-1 Compatibility Flag Derivation:
        # If any positive RULE-1 case encounters a conformance failure, set True; otherwise False.
        rule1_compatibility_fix_required = any(
            r.overall_status == ValidationStatusLevel.FAIL for r in positive_results.values()
        )

        metrics = {
            "total_positive_cases": total_positive,
            "external_parse_pass_rate": (pos_parse_passes / total_positive) if total_positive else 0.0,
            "schema_validation_pass_rate": (pos_schema_passes / total_positive) if total_positive else 0.0,
            "condition_parse_pass_rate": (pos_cond_passes / total_positive) if total_positive else 0.0,
            "semantic_preservation_pass_rate": (pos_semantic_passes / total_positive) if total_positive else 0.0,
            "overall_positive_pass_rate": (pos_overall_passes / total_positive) if total_positive else 0.0,
            "total_negative_controls": total_nc,
            "negative_control_hard_failures": nc_hard_failures,
            "negative_control_warnings": nc_warnings,
            "negative_control_hard_failure_rate": (nc_hard_failures / total_nc) if total_nc else 0.0,
            "negative_control_nonpass_detection_rate": (nc_nonpass_total / total_nc) if total_nc else 0.0,
            "in_process_total_eval_runs": total_eval_runs,
            "in_process_tool_error_runs": tool_error_runs,
            "in_process_tool_error_rate": tool_error_rate,
            "tool_error_runs": tool_error_runs,
            "total_eval_runs": total_eval_runs,
            "tool_error_rate": tool_error_rate,
            "sigma_cli_cases_checked": sigma_cli_checked,
            "sigma_cli_failures": sigma_cli_failures,
            "sigma_cli_execution_status": sigma_cli_execution_status,
            "rule1_compatibility_fix_required": rule1_compatibility_fix_required,
        }

        # 5. Write Summary Artifact
        summary_payload = {
            "environment": env_info,
            "metrics": metrics,
            "cases": {name: res.to_summary_dict() for name, res in positive_results.items()},
            "negative_controls": nc_results,
            "standalone_sigma_cli": {
                "cases_checked": sigma_cli_checked,
                "failures": sigma_cli_failures,
                "execution_status": sigma_cli_execution_status,
                "details": sigma_cli_details,
            },
        }
        summary_file = self.outputs_dir / "summary.json"
        summary_file.write_text(json.dumps(summary_payload, indent=2), encoding="utf-8")

        return summary_payload


if __name__ == "__main__":
    runner = SigmaValidationExperimentRunner()
    result = runner.run_all()
    print("RULE-2 Experiment Execution Complete.")
    print("Metrics:", json.dumps(result["metrics"], indent=2))
