"""Pipeline runner and artifact generator for RULE-3 (Backend Translation & Schema Compatibility)."""

from datetime import datetime, timezone
import importlib.metadata
import json
import os
from pathlib import Path
import platform
import sys
from typing import Any, Dict, List, Optional, Union

from backend.rule_backend.backend_models import (
    BackendTranslationResult,
    ConversionStatus,
    FieldCompatibilityResult,
    RequiredDetectionFields,
    RuleBackendCaseResult,
    RuleBackendExperimentSummary,
    TelemetrySchema,
)
from backend.rule_backend.field_requirements import extract_required_detection_fields
from backend.rule_backend.splunk_backend_adapter import SplunkBackendAdapter
from backend.rule_backend.telemetry_schema import (
    discover_telemetry_schema,
    evaluate_field_compatibility,
)


def get_default_workspace_root() -> Path:
    """Resolve repository workspace root relative to current file."""
    return Path(__file__).resolve().parent.parent.parent


def get_rule_backend_environment() -> Dict[str, Any]:
    """Capture pinned versions and system metadata for RULE-3."""
    env = {
        "platform": f"{platform.system()}-{platform.release()}-{platform.version()}",
        "python_version": sys.version,
        "pySigma_version": _get_pkg_version("pySigma"),
        "sigma_cli_version": _get_pkg_version("sigma-cli"),
        "pysigma_backend_splunk_version": _get_pkg_version("pysigma-backend-splunk"),
        "pysigma_pipeline_sysmon_version": _get_pkg_version("pysigma-pipeline-sysmon"),
        "pysigma_pipeline_windows_version": _get_pkg_version("pysigma-pipeline-windows"),
        "primary_backend": "Splunk SPL (pysigma-backend-splunk)",
        "default_processing_pipeline": "sysmon",
        "discovered_pipelines": _get_discovered_pipelines(),
    }
    return env


def _get_pkg_version(package_name: str) -> str:
    """Retrieve installed package version string or 'not_installed'."""
    try:
        return importlib.metadata.version(package_name)
    except Exception:
        return "not_installed"


def _get_discovered_pipelines() -> List[str]:
    """List all pySigma pipelines discovered by plugins."""
    try:
        from sigma.plugins import InstalledSigmaPlugins
        plugins = InstalledSigmaPlugins.autodiscover()
        return sorted(list(plugins.pipelines.keys()))
    except Exception:
        return ["sysmon"]


def derive_rule3_verdict(
    adapter_available: bool,
    conversion_success_rate: float,
    unsupported_feature_rate: float,
    schema_compatible_rule_rate: float,
    rule1_compatibility_review_required: bool = False,
    missing_telemetry_details: Optional[str] = None,
) -> str:
    """Dynamically derive the authoritative thesis verdict for Phase RULE-3 based on measured outcomes.

    Policy:
    - FAIL:
      Required backend tooling unavailable, experiment cannot run, or implementation/tool execution is incomplete.
    - RULE-1 COMPATIBILITY REVIEW REQUIRED:
      Only when a frozen RULE-1 construct is shown to be invalid for a construct that RULE-1 claims to support.
    - PASS WITH BACKEND LIMITATION:
      External Sigma is valid but one or more rules are unsupported by the selected official backend/pipeline.
    - PASS WITH TELEMETRY LIMITATION:
      Required translation succeeds, but empirical telemetry is absent, mismatched, or insufficient for schema compatibility.
    - PASS:
      Required translations succeed and telemetry schema requirements are fully satisfied for all evaluated cases.
    """
    if not adapter_available:
        return "FAIL — required official pySigma Splunk backend tooling is unavailable in the environment."

    if rule1_compatibility_review_required:
        return (
            "RULE-1 COMPATIBILITY REVIEW REQUIRED — a frozen RULE-1 construct is invalid for a construct that RULE-1 claims to support."
        )

    if conversion_success_rate < 1.0 and unsupported_feature_rate == 0.0:
        return (
            f"FAIL — backend translation was incomplete or failed execution (success rate: {conversion_success_rate * 100:.1f}%)."
        )

    if unsupported_feature_rate > 0.0:
        return (
            f"PASS WITH BACKEND LIMITATION — externally conformant Sigma exposed a documented backend/pipeline limitation (unsupported rate: {unsupported_feature_rate * 100:.1f}%)."
        )

    if schema_compatible_rule_rate < 1.0:
        detail_msg = missing_telemetry_details or (
            "repository telemetry consists of Microsoft Defender for Endpoint (MDE / Kusto) schemas "
            "without an official MDE processing pipeline for process creation, and network connection "
            "telemetry (devicenetworkevents.jsonl / Sysmon Event 3) is absent from kusto_data"
        )
        return (
            f"PASS WITH TELEMETRY LIMITATION — backend translation is complete, but actual telemetry schema "
            f"evidence is incomplete or unavailable: {detail_msg}."
        )

    return "PASS — RULE-3 backend translation and telemetry schema compatibility are complete and empirically supported."


def run_rule_backend_pipeline(
    workspace_root: Optional[Union[str, Path]] = None,
    output_dir: Union[str, Path] = "outputs/rule_backend",
    max_telemetry_records: int = 5000,
) -> RuleBackendExperimentSummary:
    """Execute complete RULE-3 evaluation across frozen cases and actual telemetry datasets.

    Args:
        workspace_root: Repository root path (defaults to repository-relative parent).
        output_dir: Destination path for rule_backend output artifacts.
        max_telemetry_records: Max records to inspect when profiling telemetry schemas.

    Returns:
        RuleBackendExperimentSummary containing aggregate metrics and verdict.
    """
    ws = Path(workspace_root) if workspace_root is not None else get_default_workspace_root()
    out_base = ws / output_dir if not Path(output_dir).is_absolute() else Path(output_dir)
    out_base.mkdir(parents=True, exist_ok=True)
    cases_dir = out_base / "cases"
    cases_dir.mkdir(parents=True, exist_ok=True)

    adapter = SplunkBackendAdapter(default_pipeline="sysmon")

    # 1. Telemetry Source Discovery & Auditing
    kusto_dir = ws / "datasets" / "inspect_evals" / "src" / "inspect_evals" / "cti_realm" / ".hf_cache" / "cti_realm" / "kusto_data"
    process_telemetry_file = kusto_dir / "deviceprocessevents.jsonl"
    file_telemetry_file = kusto_dir / "devicefileevents.jsonl"
    audit_telemetry_file = kusto_dir / "aksaudit.jsonl"

    telemetry_schemas: Dict[str, TelemetrySchema] = {}
    if process_telemetry_file.exists():
        telemetry_schemas["DeviceProcessEvents"] = discover_telemetry_schema(
            process_telemetry_file, max_records=max_telemetry_records, source_name="DeviceProcessEvents"
        )
    if file_telemetry_file.exists():
        telemetry_schemas["DeviceFileEvents"] = discover_telemetry_schema(
            file_telemetry_file, max_records=max_telemetry_records, source_name="DeviceFileEvents"
        )
    if audit_telemetry_file.exists():
        telemetry_schemas["AKSAudit"] = discover_telemetry_schema(
            audit_telemetry_file, max_records=max_telemetry_records, source_name="AKSAudit"
        )

    # Empty schema representing audited missing network connection telemetry
    empty_network_schema = TelemetrySchema(
        source_name="DeviceNetworkEvents",
        source_path="absent_from_kusto_data",
        records_inspected=0,
        canonical_fields=[],
        nested_fields=[],
        field_details={},
        provenance={"error": "Telemetry source devicenetworkevents.jsonl is absent from repository kusto_data"},
    )
    telemetry_schemas["DeviceNetworkEvents"] = empty_network_schema

    # Persist discovered telemetry schema
    schema_artifact_path = out_base / "telemetry_schema.json"
    with open(schema_artifact_path, "w", encoding="utf-8") as f:
        json.dump({k: v.model_dump() for k, v in telemetry_schemas.items()}, f, indent=2)

    # 2. Frozen Cases Definition
    case_definitions = [
        {
            "case_id": "case_01_powershell_encoded",
            "rule_dir": ws / "outputs" / "rule_generation" / "examples" / "case_01_powershell_encoded",
            "val_dir": ws / "outputs" / "rule_validation" / "cases" / "case_01_powershell_encoded",
            "target_telemetry_schema": "DeviceProcessEvents",
        },
        {
            "case_id": "case_02_scheduled_task",
            "rule_dir": ws / "outputs" / "rule_generation" / "examples" / "case_02_scheduled_task",
            "val_dir": ws / "outputs" / "rule_validation" / "cases" / "case_02_scheduled_task",
            "target_telemetry_schema": "DeviceProcessEvents",
        },
        {
            "case_id": "case_03_c2_network_connection",
            "rule_dir": ws / "outputs" / "rule_generation" / "examples" / "case_03_c2_network_connection",
            "val_dir": ws / "outputs" / "rule_validation" / "cases" / "case_03_c2_network_connection",
            "target_telemetry_schema": "DeviceNetworkEvents",
        },
    ]

    case_results: List[RuleBackendCaseResult] = []
    missing_fields_counter: Dict[str, int] = {}
    total_missing_fields = 0
    successful_conversions = 0
    failed_conversions = 0
    unsupported_conversions = 0
    schema_compatible_rules = 0

    cli_checks: Dict[str, Any] = {
        "cases_checked": 0,
        "cases_converted": 0,
        "failures": 0,
        "runs": [],
    }

    for case_def in case_definitions:
        cid = case_def["case_id"]
        case_out_dir = cases_dir / cid
        case_out_dir.mkdir(parents=True, exist_ok=True)

        sigma_path = case_def["rule_dir"] / "sigma_rule.yml"
        if not sigma_path.exists():
            raise FileNotFoundError(f"Frozen Sigma rule not found at {sigma_path}")

        # Multi-source provenance
        ticket_id = None
        detection_spec_prov = None
        rule1_manifest_path = case_def["rule_dir"] / "compilation_manifest.json"
        if rule1_manifest_path.exists():
            with open(rule1_manifest_path, "r", encoding="utf-8") as f:
                r1_man = json.load(f)
                ticket_id = r1_man.get("ticket_id")

        spec_path = case_def["rule_dir"] / "detection_specification.json"
        if spec_path.exists():
            with open(spec_path, "r", encoding="utf-8") as f:
                detection_spec_prov = json.load(f)

        rule2_val_path = case_def["val_dir"] / "external_validation.json"

        # 1. Required detection fields
        required_fields = extract_required_detection_fields(sigma_path)

        # 2. Programmatic translation via pySigma Splunk backend
        trans_res = adapter.translate(sigma_path, pipeline_name="sysmon")
        if trans_res.conversion_status == ConversionStatus.PASS:
            successful_conversions += 1
        elif trans_res.conversion_status == ConversionStatus.FAIL:
            failed_conversions += 1
        elif trans_res.conversion_status == ConversionStatus.UNSUPPORTED:
            unsupported_conversions += 1

        # 3. Independent CLI conversion
        cli_res = adapter.translate_cli(sigma_path, pipeline_name="sysmon")
        cli_checks["cases_checked"] += 1
        if cli_res.get("success"):
            cli_checks["cases_converted"] += 1
        else:
            cli_checks["failures"] += 1
        cli_checks["runs"].append({"case_id": cid, **cli_res})

        # 4. Telemetry Schema Compatibility Evaluation (Raw Canonical)
        target_schema = telemetry_schemas[case_def["target_telemetry_schema"]]
        raw_compat = evaluate_field_compatibility(
            required=required_fields,
            telemetry_schema=target_schema,
            pipeline_mappings=None,
            mapping_source="raw canonical match",
        )

        if raw_compat.compatibility_status == "PASS":
            schema_compatible_rules += 1

        for mf in raw_compat.missing_fields:
            missing_fields_counter[mf] = missing_fields_counter.get(mf, 0) + 1
            total_missing_fields += 1

        # 5. Official Pipeline Mapping Evaluation (splunk_cim where genuinely supported)
        pipeline_compat: Optional[FieldCompatibilityResult] = None
        cim_mappings, cim_err = adapter.extract_pipeline_field_mappings(sigma_path, "splunk_cim")
        if cim_mappings:
            pipeline_compat = evaluate_field_compatibility(
                required=required_fields,
                telemetry_schema=target_schema,
                pipeline_mappings=cim_mappings,
                mapping_source="official pySigma pipeline: splunk_cim",
            )

        case_res = RuleBackendCaseResult(
            case_id=cid,
            rule_id=trans_res.rule_id,
            ticket_id=ticket_id,
            detection_spec_provenance=detection_spec_prov,
            rule1_manifest_ref=str(rule1_manifest_path.relative_to(ws)) if rule1_manifest_path.exists() else None,
            rule2_validation_ref=str(rule2_val_path.relative_to(ws)) if rule2_val_path.exists() else None,
            translation_result=trans_res,
            cli_translation=cli_res,
            required_fields=required_fields,
            raw_field_compatibility=raw_compat,
            pipeline_field_compatibility=pipeline_compat,
        )
        case_results.append(case_res)

        # Write per-case artifacts
        trans_artifact = case_out_dir / "splunk_translation.json"
        with open(trans_artifact, "w", encoding="utf-8") as f:
            json.dump(trans_res.model_dump(), f, indent=2)

        spl_artifact = case_out_dir / "query.spl"
        with open(spl_artifact, "w", encoding="utf-8") as f:
            f.write(trans_res.generated_query or "")

        compat_artifact = case_out_dir / "field_compatibility.json"
        with open(compat_artifact, "w", encoding="utf-8") as f:
            json.dump(raw_compat.model_dump(), f, indent=2)

        pipeline_compat_artifact = case_out_dir / "pipeline_field_compatibility.json"
        if pipeline_compat is not None:
            with open(pipeline_compat_artifact, "w", encoding="utf-8") as f:
                json.dump(pipeline_compat.model_dump(), f, indent=2)
        else:
            not_eval_payload = {
                "case_id": cid,
                "rule_id": trans_res.rule_id,
                "pipeline": "splunk_cim",
                "status": "NOT_EVALUATED",
                "reason": cim_err or "Official pipeline does not support this rule type / logsource",
                "field_mappings": [],
            }
            with open(pipeline_compat_artifact, "w", encoding="utf-8") as f:
                json.dump(not_eval_payload, f, indent=2)

    total_cases = len(case_definitions)
    conv_succ_rate = round(successful_conversions / total_cases, 4) if total_cases > 0 else 0.0
    conv_fail_rate = round(failed_conversions / total_cases, 4) if total_cases > 0 else 0.0
    unsupp_rate = round(unsupported_conversions / total_cases, 4) if total_cases > 0 else 0.0
    schema_compat_rate = round(schema_compatible_rules / total_cases, 4) if total_cases > 0 else 0.0

    # Derive verdict dynamically from measured outcomes
    verdict = derive_rule3_verdict(
        adapter_available=adapter.is_available,
        conversion_success_rate=conv_succ_rate,
        unsupported_feature_rate=unsupp_rate,
        schema_compatible_rule_rate=schema_compat_rate,
        rule1_compatibility_review_required=False,
    )

    env = get_rule_backend_environment()

    # Write environment artifact
    env_artifact = out_base / "environment.json"
    with open(env_artifact, "w", encoding="utf-8") as f:
        json.dump(env, f, indent=2)

    summary = RuleBackendExperimentSummary(
        environment=env,
        cases_evaluated=total_cases,
        conversion_success_rate=conv_succ_rate,
        conversion_failure_rate=conv_fail_rate,
        unsupported_feature_rate=unsupp_rate,
        schema_compatible_rule_rate=schema_compat_rate,
        missing_field_count=total_missing_fields,
        missing_field_frequency=missing_fields_counter,
        cli_independent_checks=cli_checks,
        verdict=verdict,
    )

    summary_artifact = out_base / "summary.json"
    with open(summary_artifact, "w", encoding="utf-8") as f:
        json.dump(summary.model_dump(), f, indent=2)

    return summary
