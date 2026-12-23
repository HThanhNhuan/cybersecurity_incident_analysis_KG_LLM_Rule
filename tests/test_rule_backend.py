"""Unit and integration test suite for RULE-3 (Backend Translation and Telemetry Schema Compatibility)."""

import hashlib
from pathlib import Path
import pytest
import yaml

from backend.rule_backend.backend_models import (
    BackendTranslationResult,
    CompatibilityStatus,
    ConversionStatus,
    FieldCompatibilityResult,
    PredicateMappingStatus,
    RequiredDetectionFields,
    RuleBackendExperimentSummary,
    TelemetrySchema,
)
from backend.rule_backend.field_requirements import extract_required_detection_fields
from backend.rule_backend.splunk_backend_adapter import SplunkBackendAdapter
from backend.rule_backend.telemetry_schema import (
    discover_telemetry_schema,
    evaluate_field_compatibility,
    flatten_record,
)
from backend.rule_backend.backend_validation_runner import (
    derive_rule3_verdict,
    run_rule_backend_pipeline,
)

WORKSPACE_ROOT = Path(__file__).resolve().parent.parent
CASE_01_PATH = WORKSPACE_ROOT / "outputs/rule_generation/examples/case_01_powershell_encoded/sigma_rule.yml"
CASE_02_PATH = WORKSPACE_ROOT / "outputs/rule_generation/examples/case_02_scheduled_task/sigma_rule.yml"
CASE_03_PATH = WORKSPACE_ROOT / "outputs/rule_generation/examples/case_03_c2_network_connection/sigma_rule.yml"


# 1. Official Splunk backend is genuinely loaded
def test_01_official_splunk_backend_loaded():
    adapter = SplunkBackendAdapter()
    assert adapter.is_available is True
    assert adapter.backend_version == "2.1.0"
    assert adapter.BACKEND_NAME == "splunk"
    assert adapter.BACKEND_PACKAGE == "pysigma-backend-splunk"


# 2. Representative case 01 converts to SPL
def test_02_representative_case_01_converts_to_spl():
    adapter = SplunkBackendAdapter()
    res = adapter.translate(CASE_01_PATH, pipeline_name="sysmon")
    assert res.conversion_status == ConversionStatus.PASS
    assert res.generated_query is not None
    assert 'Image="*powershell.exe"' in res.generated_query
    assert 'CommandLine="*-enc*"' in res.generated_query
    assert "EventID=1" in res.generated_query


# 3. Representative case 02 converts to SPL
def test_03_representative_case_02_converts_to_spl():
    adapter = SplunkBackendAdapter()
    res = adapter.translate(CASE_02_PATH, pipeline_name="sysmon")
    assert res.conversion_status == ConversionStatus.PASS
    assert res.generated_query is not None
    assert 'Image="*schtasks.exe"' in res.generated_query
    assert 'CommandLine="*/create*"' in res.generated_query
    assert "EventID=1" in res.generated_query


# 4. Representative case 03 converts to SPL
def test_04_representative_case_03_converts_to_spl():
    adapter = SplunkBackendAdapter()
    res = adapter.translate(CASE_03_PATH, pipeline_name="sysmon")
    assert res.conversion_status == ConversionStatus.PASS
    assert res.generated_query is not None
    assert 'DestinationIp="198.51.100.25"' in res.generated_query
    assert "DestinationPort=443" in res.generated_query
    assert "EventID=3" in res.generated_query


# 5. Generated query is non-empty
def test_05_generated_query_non_empty():
    adapter = SplunkBackendAdapter()
    for p in [CASE_01_PATH, CASE_02_PATH, CASE_03_PATH]:
        res = adapter.translate(p, pipeline_name="sysmon")
        assert res.generated_query is not None
        assert len(res.generated_query.strip()) > 10


# 6. Query hash deterministic for identical input/toolchain
def test_06_query_hash_deterministic():
    adapter = SplunkBackendAdapter()
    res1 = adapter.translate(CASE_01_PATH, pipeline_name="sysmon")
    res2 = adapter.translate(CASE_01_PATH, pipeline_name="sysmon")
    assert res1.generated_query == res2.generated_query
    assert res1.generated_query_sha256 == res2.generated_query_sha256
    expected_hash = hashlib.sha256(res1.generated_query.encode("utf-8")).hexdigest()
    assert res1.generated_query_sha256 == expected_hash


# 7. Required field extraction for case 01
def test_07_required_field_extraction_case_01():
    req = extract_required_detection_fields(CASE_01_PATH)
    assert req.rule_id == "7483f79b-58bf-55aa-9326-b278000d43d9"
    assert req.logsource_category == "process_creation"
    assert req.logsource_product == "windows"
    assert req.logsource_service == "sysmon"
    assert req.required_fields == ["CommandLine", "Image"]


# 8. Required field extraction for case 02
def test_08_required_field_extraction_case_02():
    req = extract_required_detection_fields(CASE_02_PATH)
    assert req.rule_id == "e6eabe28-81a5-5597-b51c-cc81142b3172"
    assert req.logsource_category == "process_creation"
    assert req.logsource_product == "windows"
    assert req.logsource_service == "sysmon"
    assert req.required_fields == ["CommandLine", "Image"]


# 9. Required field extraction for case 03
def test_09_required_field_extraction_case_03():
    req = extract_required_detection_fields(CASE_03_PATH)
    assert req.rule_id == "f8e70299-37c4-51c7-b2bd-706858d449f4"
    assert req.logsource_category == "network_connection"
    assert req.logsource_product == "windows"
    assert req.logsource_service == "sysmon"
    assert req.required_fields == ["DestinationIp", "DestinationPort"]


# 10. Actual telemetry schema extraction
def test_10_actual_telemetry_schema_extraction():
    telemetry_file = WORKSPACE_ROOT / "datasets/inspect_evals/src/inspect_evals/cti_realm/.hf_cache/cti_realm/kusto_data/deviceprocessevents.jsonl"
    if telemetry_file.exists():
        schema = discover_telemetry_schema(telemetry_file, max_records=100)
        assert schema.records_inspected > 0
        assert "ProcessCommandLine" in schema.canonical_fields
        assert "FileName" in schema.canonical_fields
        assert "FolderPath" in schema.canonical_fields
    else:
        pytest.skip("Telemetry file not found in test environment.")


# 11. Nested field extraction if telemetry contains nested JSON
def test_11_nested_field_extraction_deterministic():
    sample_records = [
        {
            "EventID": 1,
            "process": {
                "executable": "powershell.exe",
                "command_line": "-enc abc",
                "parent": {
                    "pid": 1234,
                    "name": "explorer.exe",
                },
            },
        }
    ]
    schema = discover_telemetry_schema(sample_records, max_records=10)
    assert "EventID" in schema.canonical_fields
    assert "process.executable" in schema.canonical_fields
    assert "process.command_line" in schema.canonical_fields
    assert "process.parent.pid" in schema.canonical_fields
    assert "process.parent.name" in schema.canonical_fields
    assert "process.executable" in schema.nested_fields
    assert "process.parent.pid" in schema.nested_fields


# 12. Full field match produces PASS
def test_12_full_field_match_produces_pass():
    required = RequiredDetectionFields(
        rule_id="test-rule-pass",
        required_fields=["CommandLine", "Image"],
    )
    schema = TelemetrySchema(
        source_name="sysmon_telemetry",
        source_path="mock",
        records_inspected=10,
        canonical_fields=["EventID", "Image", "CommandLine", "User"],
        nested_fields=[],
    )
    compat = evaluate_field_compatibility(required, schema)
    assert compat.compatibility_status == CompatibilityStatus.PASS
    assert compat.field_coverage == 1.0
    assert compat.matched_fields == ["CommandLine", "Image"]
    assert compat.missing_fields == []


# 13. Partial field match produces PARTIAL
def test_13_partial_field_match_produces_partial():
    required = RequiredDetectionFields(
        rule_id="test-rule-partial",
        required_fields=["CommandLine", "Image"],
    )
    schema = TelemetrySchema(
        source_name="partial_telemetry",
        source_path="mock",
        records_inspected=10,
        canonical_fields=["EventID", "Image", "User"],
        nested_fields=[],
    )
    compat = evaluate_field_compatibility(required, schema)
    assert compat.compatibility_status == CompatibilityStatus.PARTIAL
    assert compat.field_coverage == 0.5
    assert compat.matched_fields == ["Image"]
    assert compat.missing_fields == ["CommandLine"]


# 14. Missing fields produces FAIL
def test_14_missing_fields_produces_fail():
    required = RequiredDetectionFields(
        rule_id="test-rule-fail",
        required_fields=["CommandLine", "Image"],
    )
    schema = TelemetrySchema(
        source_name="mde_telemetry",
        source_path="mock",
        records_inspected=10,
        canonical_fields=["ProcessCommandLine", "FileName", "FolderPath"],
        nested_fields=[],
    )
    compat = evaluate_field_compatibility(required, schema)
    assert compat.compatibility_status == CompatibilityStatus.FAIL
    assert compat.field_coverage == 0.0
    assert compat.matched_fields == []
    assert compat.missing_fields == ["CommandLine", "Image"]


# 15. No invented aliases policy
def test_15_no_invented_aliases_policy():
    required = RequiredDetectionFields(
        rule_id="test-rule-alias",
        required_fields=["Image"],
    )
    # Schema has FileName, which is semantically similar to Image, but strictly unaliased
    schema = TelemetrySchema(
        source_name="strict_schema",
        source_path="mock",
        records_inspected=10,
        canonical_fields=["FileName"],
        nested_fields=[],
    )
    compat = evaluate_field_compatibility(required, schema, pipeline_mappings=None)
    # Without official pipeline mapping, Image is NOT aliased to FileName
    assert compat.compatibility_status == CompatibilityStatus.FAIL
    assert "Image" in compat.missing_fields
    assert compat.field_mappings[0].mapping_source == "raw canonical match"
    assert compat.field_mappings[0].compatible is False


# 16. Official pipeline mapping provenance obtained dynamically from pySigma
def test_16_official_pipeline_mapping_provenance_retained():
    adapter = SplunkBackendAdapter()
    extracted_mappings, err = adapter.extract_pipeline_field_mappings(CASE_01_PATH, "splunk_cim")
    assert err is None
    assert extracted_mappings is not None
    # Transformations originate dynamically from the actual installed pySigma splunk_cim pipeline
    assert extracted_mappings == {
        "CommandLine": "Processes.process",
        "Image": "Processes.process_path",
    }

    required = extract_required_detection_fields(CASE_01_PATH)
    schema = TelemetrySchema(
        source_name="cim_data_model",
        source_path="mock",
        records_inspected=10,
        canonical_fields=["Processes.process", "Processes.process_path"],
        nested_fields=[],
    )
    compat = evaluate_field_compatibility(
        required,
        schema,
        pipeline_mappings=extracted_mappings,
        mapping_source="official pySigma pipeline: splunk_cim",
    )
    assert compat.compatibility_status == CompatibilityStatus.PASS
    assert compat.field_coverage == 1.0
    assert len(compat.field_mappings) == 2
    for m in compat.field_mappings:
        assert m.mapping_source == "official pySigma pipeline: splunk_cim"
        assert m.compatible is True


# 17. Unavailable backend produces TOOL_UNAVAILABLE
def test_17_unavailable_backend_produces_tool_unavailable():
    adapter = SplunkBackendAdapter()
    adapter._is_available = False
    res = adapter.translate(CASE_01_PATH)
    assert res.conversion_status == ConversionStatus.TOOL_UNAVAILABLE
    assert any("not installed" in e for e in res.conversion_errors)


# 18. Conversion exception does not silently pass
def test_18_conversion_exception_does_not_silently_pass():
    adapter = SplunkBackendAdapter()
    invalid_sigma = "invalid: [yaml: broken"
    res = adapter.translate(invalid_sigma)
    assert res.conversion_status == ConversionStatus.FAIL
    assert res.generated_query is None
    assert len(res.conversion_errors) > 0


# 19. Semantic query mapping test for supported predicates
def test_19_semantic_query_mapping_audit():
    adapter = SplunkBackendAdapter()
    res = adapter.translate(CASE_01_PATH, pipeline_name="sysmon")
    assert len(res.semantic_predicate_mappings) == 2
    for mapping in res.semantic_predicate_mappings:
        assert mapping.status == PredicateMappingStatus.PROVEN
        assert mapping.target_query_fragment is not None


# 20. CLI conversion executes cleanly
def test_20_cli_translation_execution():
    adapter = SplunkBackendAdapter()
    res = adapter.translate_cli(CASE_01_PATH, pipeline_name="sysmon")
    assert res["success"] is True
    assert res["exit_code"] == 0
    assert 'EventID=1 Image="*powershell.exe" CommandLine="*-enc*"' in res["query"]


# 21. Pipeline runner generates valid artifacts
def test_21_pipeline_runner_generates_valid_artifacts(tmp_path):
    summary = run_rule_backend_pipeline(
        workspace_root=WORKSPACE_ROOT,
        output_dir=tmp_path,
        max_telemetry_records=50,
    )
    assert summary.cases_evaluated == 3
    assert summary.conversion_success_rate == 1.0
    assert summary.conversion_failure_rate == 0.0
    assert summary.unsupported_feature_rate == 0.0
    assert (tmp_path / "environment.json").exists()
    assert (tmp_path / "summary.json").exists()
    assert (tmp_path / "telemetry_schema.json").exists()
    assert (tmp_path / "cases/case_01_powershell_encoded/splunk_translation.json").exists()
    assert (tmp_path / "cases/case_01_powershell_encoded/query.spl").exists()
    assert (tmp_path / "cases/case_01_powershell_encoded/field_compatibility.json").exists()
    assert (tmp_path / "cases/case_01_powershell_encoded/pipeline_field_compatibility.json").exists()
    assert (tmp_path / "cases/case_02_scheduled_task/pipeline_field_compatibility.json").exists()
    assert (tmp_path / "cases/case_03_c2_network_connection/pipeline_field_compatibility.json").exists()


# 22. Dynamic verdict derivation under synthetic/injected states
def test_22_verdict_derivation_states():
    # 1. Tool unavailable -> FAIL
    v1 = derive_rule3_verdict(
        adapter_available=False,
        conversion_success_rate=0.0,
        unsupported_feature_rate=0.0,
        schema_compatible_rule_rate=0.0,
    )
    assert v1.startswith("FAIL")
    assert "tooling is unavailable" in v1

    # 2. RULE-1 compatibility review required
    v2 = derive_rule3_verdict(
        adapter_available=True,
        conversion_success_rate=0.67,
        unsupported_feature_rate=0.0,
        schema_compatible_rule_rate=0.0,
        rule1_compatibility_review_required=True,
    )
    assert v2.startswith("RULE-1 COMPATIBILITY REVIEW REQUIRED")

    # 3. Conversion failure / incomplete -> FAIL
    v3 = derive_rule3_verdict(
        adapter_available=True,
        conversion_success_rate=0.67,
        unsupported_feature_rate=0.0,
        schema_compatible_rule_rate=0.0,
    )
    assert v3.startswith("FAIL")
    assert "incomplete" in v3

    # 4. Backend limitation (unsupported syntax)
    v4 = derive_rule3_verdict(
        adapter_available=True,
        conversion_success_rate=0.67,
        unsupported_feature_rate=0.33,
        schema_compatible_rule_rate=0.0,
    )
    assert v4.startswith("PASS WITH BACKEND LIMITATION")

    # 5. Telemetry limitation (success=1.0, schema<1.0)
    v5 = derive_rule3_verdict(
        adapter_available=True,
        conversion_success_rate=1.0,
        unsupported_feature_rate=0.0,
        schema_compatible_rule_rate=0.0,
    )
    assert v5.startswith("PASS WITH TELEMETRY LIMITATION")

    # 6. Full PASS (success=1.0, schema=1.0)
    v6 = derive_rule3_verdict(
        adapter_available=True,
        conversion_success_rate=1.0,
        unsupported_feature_rate=0.0,
        schema_compatible_rule_rate=1.0,
    )
    assert v6.startswith("PASS —")


# 23. Null-valued telemetry fields do not crash schema discovery
def test_23_null_valued_telemetry_fields_safe():
    records = [
        {"id": 1, "missing_val": None, "str_val": "data"},
        {"id": 2, "missing_val": None, "str_val": None},
        {"id": 3, "nested": {"inner_null": None, "inner_str": "val"}},
    ]
    schema = discover_telemetry_schema(records, max_records=10)
    assert "missing_val" in schema.canonical_fields
    assert "nested.inner_null" in schema.canonical_fields
    assert schema.field_details["missing_val"].data_type == "null"
    assert schema.field_details["missing_val"].sample_values == []
    assert schema.field_details["str_val"].sample_values == ["data"]


# 24. Pipeline mapping for unsupported logsource handled gracefully
def test_24_pipeline_mapping_unsupported_logsource_handled_gracefully():
    adapter = SplunkBackendAdapter()
    # Case 03 is network_connection, which splunk_cim explicitly rejects
    extracted_mappings, err = adapter.extract_pipeline_field_mappings(CASE_03_PATH, "splunk_cim")
    assert extracted_mappings is None
    assert err is not None
    assert "Rule type not yet supported" in err


# 25. Pipeline field compatibility artifact persistence and NOT_EVALUATED handling
def test_25_pipeline_field_compatibility_artifacts_persisted(tmp_path):
    summary = run_rule_backend_pipeline(
        workspace_root=WORKSPACE_ROOT,
        output_dir=tmp_path,
        max_telemetry_records=50,
    )
    import json

    # Case 01: supported by splunk_cim -> full FieldCompatibilityResult
    c1_path = tmp_path / "cases/case_01_powershell_encoded/pipeline_field_compatibility.json"
    assert c1_path.exists()
    with open(c1_path, "r", encoding="utf-8") as f:
        c1_data = json.load(f)
    assert c1_data["rule_id"] == "7483f79b-58bf-55aa-9326-b278000d43d9"
    assert c1_data["compatibility_status"] == "FAIL"
    assert any("splunk_cim" in m["mapping_source"] for m in c1_data["field_mappings"])

    # Case 02: supported by splunk_cim -> full FieldCompatibilityResult
    c2_path = tmp_path / "cases/case_02_scheduled_task/pipeline_field_compatibility.json"
    assert c2_path.exists()
    with open(c2_path, "r", encoding="utf-8") as f:
        c2_data = json.load(f)
    assert c2_data["rule_id"] == "e6eabe28-81a5-5597-b51c-cc81142b3172"
    assert c2_data["compatibility_status"] == "FAIL"

    # Case 03: network_connection unsupported by splunk_cim -> machine-readable NOT_EVALUATED
    c3_path = tmp_path / "cases/case_03_c2_network_connection/pipeline_field_compatibility.json"
    assert c3_path.exists()
    with open(c3_path, "r", encoding="utf-8") as f:
        c3_data = json.load(f)
    assert c3_data["case_id"] == "case_03_c2_network_connection"
    assert c3_data["pipeline"] == "splunk_cim"
    assert c3_data["status"] == "NOT_EVALUATED"
    assert "Rule type not yet supported" in c3_data["reason"]
    assert c3_data["field_mappings"] == []


# 26. CLI resolution is portable across different working directories
def test_26_cli_resolution_portable_from_different_cwd(monkeypatch, tmp_path):
    adapter = SplunkBackendAdapter()
    # Execute CLI conversion with current working directory switched to tmp_path
    monkeypatch.chdir(tmp_path)
    res = adapter.translate_cli(CASE_01_PATH, pipeline_name="sysmon")
    assert res["success"] is True
    assert res["exit_code"] == 0
    assert 'EventID=1 Image="*powershell.exe" CommandLine="*-enc*"' in res["query"]

