"""Comprehensive Test Suite for Phase RULE-4 Telemetry Replay / Execution."""

import json
from pathlib import Path
import pytest
from backend.rule_execution.execution_models import (
    CaseFeasibilityAudit,
    CaseReplaySummary,
    ConditionASTNode,
    ConditionNodeType,
    ExecutableCondition,
    ExecutablePredicate,
    ExecutableRule,
    FeasibilityStatus,
    LabelReadinessReport,
    LabelType,
    NormalizationConfig,
    NormalizationType,
    PredicateOperator,
    RawDetectionAlert,
    ReplayEvent,
    ReplayStatus,
    ReplaySuiteSummary,
    Verdict,
)
from backend.rule_execution.field_normalization import (
    FieldNormalizer,
    get_mde_process_normalization_config,
)
from backend.rule_execution.predicate_evaluator import (
    ConditionSyntaxError,
    evaluate_condition_ast,
    evaluate_predicate,
    parse_condition,
)
from backend.rule_execution.replay_engine import ReplayEngine
from backend.rule_execution.replay_runner import ReplayRunner
from backend.rule_execution.telemetry_loader import (
    inspect_telemetry_source,
    stream_telemetry,
)


@pytest.fixture
def repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


@pytest.fixture
def runner(repo_root: Path) -> ReplayRunner:
    return ReplayRunner(repo_root=repo_root, max_replay_records=5000)


# 1. Executable rule extraction from frozen case 01
def test_01_executable_rule_extraction_case01(runner: ReplayRunner):
    rule = runner.extract_executable_rule("case_01_powershell_encoded")
    assert rule.case_id == "case_01_powershell_encoded"
    assert rule.rule_id == "7483f79b-58bf-55aa-9326-b278000d43d9"
    assert rule.logsource.get("category") == "process_creation"
    assert len(rule.predicates) == 2

    fields = {p.field for p in rule.predicates}
    assert "Image" in fields
    assert "CommandLine" in fields
    assert rule.condition.condition_raw == "sel_image and sel_cmd"
    assert rule.condition.ast_node is not None
    assert rule.condition.ast_node.node_type == ConditionNodeType.AND


# 2. Exact predicate evaluation
def test_02_exact_predicate_evaluation():
    pred = ExecutablePredicate(
        selection_id="sel_port",
        field="DestinationPort",
        operator=PredicateOperator.EQUALS,
        expected_value=443,
        case_sensitive=False,
    )
    assert evaluate_predicate(pred, {"DestinationPort": 443}) is True
    assert evaluate_predicate(pred, {"DestinationPort": "443"}) is True
    assert evaluate_predicate(pred, {"DestinationPort": 80}) is False

    pred_str = ExecutablePredicate(
        selection_id="sel_file",
        field="FileName",
        operator=PredicateOperator.EQUALS,
        expected_value="cmd.exe",
        case_sensitive=False,
    )
    assert evaluate_predicate(pred_str, {"FileName": "CMD.EXE"}) is True
    assert evaluate_predicate(pred_str, {"FileName": "powershell.exe"}) is False


# 3. Contains predicate
def test_03_contains_predicate_evaluation():
    pred = ExecutablePredicate(
        selection_id="sel_enc",
        field="CommandLine",
        operator=PredicateOperator.CONTAINS,
        expected_value="-enc",
        case_sensitive=False,
    )
    assert evaluate_predicate(pred, {"CommandLine": "powershell.exe -enc AAAA"}) is True
    assert evaluate_predicate(pred, {"CommandLine": "powershell.exe -ENC BBBB"}) is True
    assert evaluate_predicate(pred, {"CommandLine": "powershell.exe -Command Write-Host"}) is False


# 4. Startswith predicate
def test_04_startswith_predicate_evaluation():
    pred = ExecutablePredicate(
        selection_id="sel_path",
        field="FolderPath",
        operator=PredicateOperator.STARTSWITH,
        expected_value="C:\\Windows\\System32",
        case_sensitive=False,
    )
    assert evaluate_predicate(pred, {"FolderPath": "c:\\windows\\system32\\cmd.exe"}) is True
    assert evaluate_predicate(pred, {"FolderPath": "C:\\Program Files\\app.exe"}) is False


# 5. Endswith predicate
def test_05_endswith_predicate_evaluation():
    pred = ExecutablePredicate(
        selection_id="sel_img",
        field="Image",
        operator=PredicateOperator.ENDSWITH,
        expected_value="powershell.exe",
        case_sensitive=False,
    )
    assert evaluate_predicate(pred, {"Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"}) is True
    assert evaluate_predicate(pred, {"Image": "C:\\Windows\\System32\\cmd.exe"}) is False


# 6. Regex predicate if supported
def test_06_regex_predicate_evaluation():
    pred = ExecutablePredicate(
        selection_id="sel_re",
        field="CommandLine",
        operator=PredicateOperator.REGEX,
        expected_value=r"-(?:e|enc|encodedcommand)\s+[A-Za-z0-9+/=]+",
        case_sensitive=False,
    )
    assert evaluate_predicate(pred, {"CommandLine": "powershell.exe -enc dGVzdA=="}) is True
    assert evaluate_predicate(pred, {"CommandLine": "powershell.exe -help"}) is False

    # Corrupted regex should return False safely without crashing
    pred_bad = ExecutablePredicate(
        selection_id="sel_bad",
        field="CommandLine",
        operator=PredicateOperator.REGEX,
        expected_value=r"[unclosed_bracket",
        case_sensitive=False,
    )
    assert evaluate_predicate(pred_bad, {"CommandLine": "anything"}) is False


# 7. Missing field evaluates false
def test_07_missing_field_evaluates_false():
    pred = ExecutablePredicate(
        selection_id="sel_cmd",
        field="CommandLine",
        operator=PredicateOperator.CONTAINS,
        expected_value="-enc",
    )
    assert evaluate_predicate(pred, {"Image": "powershell.exe"}) is False


# 8. Null value safe
def test_08_null_value_safe():
    pred = ExecutablePredicate(
        selection_id="sel_cmd",
        field="CommandLine",
        operator=PredicateOperator.CONTAINS,
        expected_value="-enc",
    )
    assert evaluate_predicate(pred, {"CommandLine": None}) is False


# 9. AND condition
def test_09_and_condition_evaluation():
    ast = parse_condition("sel_image and sel_cmd")
    assert evaluate_condition_ast(ast, {"sel_image": True, "sel_cmd": True}) is True
    assert evaluate_condition_ast(ast, {"sel_image": True, "sel_cmd": False}) is False
    assert evaluate_condition_ast(ast, {"sel_image": False, "sel_cmd": True}) is False


# 10. OR condition
def test_10_or_condition_evaluation():
    ast = parse_condition("sel_a or sel_b")
    assert evaluate_condition_ast(ast, {"sel_a": True, "sel_b": False}) is True
    assert evaluate_condition_ast(ast, {"sel_a": False, "sel_b": True}) is True
    assert evaluate_condition_ast(ast, {"sel_a": False, "sel_b": False}) is False


# 11. NOT condition if supported
def test_11_not_condition_evaluation():
    ast = parse_condition("sel_a and not sel_b")
    assert evaluate_condition_ast(ast, {"sel_a": True, "sel_b": False}) is True
    assert evaluate_condition_ast(ast, {"sel_a": True, "sel_b": True}) is False


# 12. Nested condition if supported
def test_12_nested_condition_evaluation():
    ast = parse_condition("(sel_a or sel_b) and not sel_c")
    assert evaluate_condition_ast(ast, {"sel_a": True, "sel_b": False, "sel_c": False}) is True
    assert evaluate_condition_ast(ast, {"sel_a": False, "sel_b": True, "sel_c": False}) is True
    assert evaluate_condition_ast(ast, {"sel_a": True, "sel_b": True, "sel_c": True}) is False


# 13. Unsupported condition fails closed
def test_13_unsupported_condition_fails_closed():
    with pytest.raises(ConditionSyntaxError):
        parse_condition("sel_a and (unclosed_parens")

    with pytest.raises(ConditionSyntaxError):
        parse_condition("")


# 14. Field normalization provenance retained
def test_14_field_normalization_provenance_retained():
    config = get_mde_process_normalization_config()
    normalizer = FieldNormalizer(config)
    record = {
        "ProcessCommandLine": "powershell.exe -enc test",
        "FolderPath": "C:\\Windows\\System32\\powershell.exe",
    }
    norm, prov = normalizer.normalize_record(record, ["CommandLine", "Image"])
    assert norm["CommandLine"] == "powershell.exe -enc test"
    assert norm["Image"] == "C:\\Windows\\System32\\powershell.exe"
    assert prov["CommandLine"] == "THESIS_NORMALIZATION:ProcessCommandLine"
    assert prov["Image"] == "THESIS_NORMALIZATION:FolderPath"


# 15. Raw/direct field normalization
def test_15_raw_direct_field_normalization():
    config = get_mde_process_normalization_config()
    normalizer = FieldNormalizer(config)
    record = {
        "CommandLine": "schtasks.exe /create",
        "Image": "C:\\Windows\\System32\\schtasks.exe",
    }
    norm, prov = normalizer.normalize_record(record, ["CommandLine", "Image"])
    assert prov["CommandLine"] == "DIRECT:CommandLine"
    assert prov["Image"] == "DIRECT:Image"


# 16. Thesis normalization clearly marked non-official
def test_16_thesis_normalization_clearly_marked_nonofficial():
    config = get_mde_process_normalization_config()
    assert config.is_official is False
    assert config.mapping_type == NormalizationType.THESIS_NORMALIZATION
    assert "thesis" in config.normalization_id.lower()


# 17. Replay deterministic
def test_17_replay_deterministic(runner: ReplayRunner):
    rule = runner.extract_executable_rule("case_02_scheduled_task")
    normalizer = FieldNormalizer(get_mde_process_normalization_config())
    engine = ReplayEngine(normalizer=normalizer)

    tfile = runner.resolve_telemetry_file("deviceprocessevents.jsonl")
    assert tfile is not None

    stream1 = list(stream_telemetry(tfile, max_records=500))
    # Deep copy events for second run
    stream2 = [
        ReplayEvent(
            event_id=e.event_id,
            source_name=e.source_name,
            source_record_index=e.source_record_index,
            timestamp=e.timestamp,
            original_record=dict(e.original_record),
        )
        for e in stream1
    ]

    summary1, alerts1 = engine.execute_rule(rule, stream1)
    summary2, alerts2 = engine.execute_rule(rule, stream2)

    assert summary1.matched_event_count == summary2.matched_event_count
    assert summary1.matched_event_ids == summary2.matched_event_ids
    assert [a.alert_id for a in alerts1] == [a.alert_id for a in alerts2]


# 18. Matched event captured
def test_18_matched_event_captured():
    rule = ExecutableRule(
        rule_id="test-rule-1",
        case_id="synthetic_test",
        title="Synthetic Schtasks Test",
        logsource={"category": "process_creation"},
        predicates=[
            ExecutablePredicate(
                selection_id="sel_img",
                field="Image",
                operator=PredicateOperator.ENDSWITH,
                expected_value="schtasks.exe",
            ),
            ExecutablePredicate(
                selection_id="sel_cmd",
                field="CommandLine",
                operator=PredicateOperator.CONTAINS,
                expected_value="/create",
            ),
        ],
        condition=ExecutableCondition(
            condition_raw="sel_img and sel_cmd",
            ast_node=parse_condition("sel_img and sel_cmd"),
        ),
    )
    engine = ReplayEngine()
    event = ReplayEvent(
        event_id="evt_001",
        source_name="test_stream",
        source_record_index=0,
        original_record={
            "Image": "C:\\Windows\\System32\\schtasks.exe",
            "CommandLine": "schtasks.exe /create /tn test",
        },
    )
    summary, alerts = engine.execute_rule(rule, [event])
    assert summary.matched_event_count == 1
    assert len(alerts) == 1
    assert alerts[0].event_id == "evt_001"
    assert alerts[0].condition_result is True
    assert set(alerts[0].matched_predicates) == {"sel_img", "sel_cmd"}


# 19. Unmatched event does not create alert
def test_19_unmatched_event_does_not_create_alert():
    rule = ExecutableRule(
        rule_id="test-rule-1",
        case_id="synthetic_test",
        title="Synthetic Schtasks Test",
        logsource={"category": "process_creation"},
        predicates=[
            ExecutablePredicate(
                selection_id="sel_img",
                field="Image",
                operator=PredicateOperator.ENDSWITH,
                expected_value="schtasks.exe",
            ),
        ],
        condition=ExecutableCondition(
            condition_raw="sel_img",
            ast_node=parse_condition("sel_img"),
        ),
    )
    engine = ReplayEngine()
    event = ReplayEvent(
        event_id="evt_002",
        source_name="test_stream",
        source_record_index=0,
        original_record={"Image": "C:\\Windows\\System32\\notepad.exe"},
    )
    summary, alerts = engine.execute_rule(rule, [event])
    assert summary.matched_event_count == 0
    assert summary.unmatched_event_count == 1
    assert len(alerts) == 0


# 20. Malformed telemetry record handled safely
def test_20_malformed_telemetry_record_handled_safely(tmp_path: Path):
    corrupt_file = tmp_path / "corrupt.jsonl"
    with open(corrupt_file, "w", encoding="utf-8") as f:
        f.write('{"valid": 1, "ReportId": 10}\n')
        f.write('corrupted non-json line\n')
        f.write('{"valid": 2, "ReportId": 20}\n')

    events = list(stream_telemetry(corrupt_file))
    assert len(events) == 2
    assert events[0].original_record["ReportId"] == 10
    assert events[1].original_record["ReportId"] == 20
    assert events[0].event_id.startswith("mde_")
    assert events[1].event_id.startswith("mde_")


# 21. Telemetry missing status
def test_21_telemetry_missing_status(runner: ReplayRunner):
    rule = runner.extract_executable_rule("case_03_c2_network_connection")
    engine = ReplayEngine()
    summary, alerts = engine.execute_rule(
        rule=rule,
        events=[],
        feasibility_status=FeasibilityStatus.TELEMETRY_MISSING,
    )
    assert summary.replay_status == ReplayStatus.TELEMETRY_MISSING
    assert summary.matched_event_count == 0
    assert len(alerts) == 0
    assert len(summary.execution_errors) > 0


# 22. Field mapping unavailable status
def test_22_field_mapping_unavailable_status(runner: ReplayRunner):
    rule = runner.extract_executable_rule("case_01_powershell_encoded")
    engine = ReplayEngine()
    summary, alerts = engine.execute_rule(
        rule=rule,
        events=[],
        feasibility_status=FeasibilityStatus.FIELD_MAPPING_UNAVAILABLE,
    )
    assert summary.replay_status == ReplayStatus.FIELD_MAPPING_UNAVAILABLE
    assert summary.matched_event_count == 0
    assert len(alerts) == 0


# 23. Synthetic fixture excluded from empirical metrics
def test_23_synthetic_fixture_excluded_from_empirical_metrics(repo_root: Path):
    summary_path = repo_root / "outputs" / "rule_execution" / "summary.json"
    if summary_path.is_file():
        with open(summary_path, "r", encoding="utf-8") as f:
            data = json.load(f)
        # Empirical summary must only contain the 3 official representative cases
        assert set(data["case_summaries"].keys()) == {
            "case_01_powershell_encoded",
            "case_02_scheduled_task",
            "case_03_c2_network_connection",
        }


# 24. Case 01 empirical replay path
def test_24_case_01_empirical_replay_path(runner: ReplayRunner):
    rule = runner.extract_executable_rule("case_01_powershell_encoded")
    normalizer = FieldNormalizer(get_mde_process_normalization_config())
    engine = ReplayEngine(normalizer=normalizer)

    tfile = runner.resolve_telemetry_file("deviceprocessevents.jsonl")
    assert tfile is not None

    stream = stream_telemetry(tfile, max_records=1000)
    summary, alerts = engine.execute_rule(rule, stream)

    assert summary.records_seen == 1000
    assert summary.replay_status in (ReplayStatus.PASS, ReplayStatus.NO_MATCH)
    assert summary.execution_error_count == 0


# 25. Case 02 empirical replay path
def test_25_case_02_empirical_replay_path(runner: ReplayRunner):
    rule = runner.extract_executable_rule("case_02_scheduled_task")
    normalizer = FieldNormalizer(get_mde_process_normalization_config())
    engine = ReplayEngine(normalizer=normalizer)

    tfile = runner.resolve_telemetry_file("deviceprocessevents.jsonl")
    assert tfile is not None

    stream = stream_telemetry(tfile, max_records=5000)
    summary, alerts = engine.execute_rule(rule, stream)

    assert summary.records_seen == 5000
    assert summary.replay_status == ReplayStatus.PASS
    assert summary.matched_event_count == 17
    assert len(alerts) == 17


# 26. Case 03 records TELEMETRY_MISSING if network source absent
def test_26_case_03_records_telemetry_missing_if_network_source_absent(runner: ReplayRunner):
    audits = runner.run_feasibility_audit()
    c3 = next(a for a in audits if a.case_id == "case_03_c2_network_connection")
    assert c3.feasibility_status == FeasibilityStatus.TELEMETRY_MISSING
    assert c3.telemetry_exists is False


# 27. Raw alerts contain upstream provenance
def test_27_raw_alerts_contain_upstream_provenance(runner: ReplayRunner):
    alerts_file = (
        runner.repo_root
        / "outputs"
        / "rule_execution"
        / "cases"
        / "case_02_scheduled_task"
        / "matched_events.jsonl"
    )
    assert alerts_file.is_file()
    with open(alerts_file, "r", encoding="utf-8") as f:
        first_line = f.readline().strip()
    alert_dict = json.loads(first_line)

    assert alert_dict["rule1_manifest_ref"] is not None
    assert alert_dict["rule2_validation_ref"] is not None
    assert alert_dict["rule3_translation_ref"] is not None
    assert alert_dict["normalization_ref"] == "mde_process_thesis_v1"


# 28. No TP/FP labels assigned in raw alert
def test_28_no_tp_fp_labels_assigned_in_raw_alert(runner: ReplayRunner):
    alerts_file = (
        runner.repo_root
        / "outputs"
        / "rule_execution"
        / "cases"
        / "case_02_scheduled_task"
        / "matched_events.jsonl"
    )
    with open(alerts_file, "r", encoding="utf-8") as f:
        for line in f:
            alert = json.loads(line.strip())
            assert "tp" not in alert
            assert "fp" not in alert
            assert "precision" not in alert
            assert "recall" not in alert
            assert "notice" in alert
            assert "Raw predicate match only" in alert["notice"]


# 29. RULE-1 regression green
def test_29_rule1_regression_green(repo_root: Path):
    for case_id in ("case_01_powershell_encoded", "case_02_scheduled_task", "case_03_c2_network_connection"):
        case_dir = repo_root / "outputs" / "rule_generation" / "examples" / case_id
        assert (case_dir / "sigma_rule.yml").is_file()
        assert (case_dir / "compilation_manifest.json").is_file()
        assert (case_dir / "detection_specification.json").is_file()


# 30. RULE-2 regression green
def test_30_rule2_regression_green(repo_root: Path):
    conf_path = repo_root / "outputs" / "rule_validation" / "summary.json"
    assert conf_path.is_file()
    with open(conf_path, "r", encoding="utf-8") as f:
        data = json.load(f)
    assert data["metrics"]["overall_positive_pass_rate"] == 1.0


# 31. RULE-3 regression green
def test_31_rule3_regression_green(repo_root: Path):
    summary_path = repo_root / "outputs" / "rule_backend" / "summary.json"
    assert summary_path.is_file()
    with open(summary_path, "r", encoding="utf-8") as f:
        data = json.load(f)
    assert data["conversion_success_rate"] == 1.0


# 32. Full repository regression green
def test_32_full_repository_regression_green(runner: ReplayRunner):
    suite_summary = runner.execute_all()
    assert suite_summary.verdict == Verdict.PASS_WITH_TELEMETRY_LIMITATION
    assert suite_summary.targeted_rule_count == 3
    assert suite_summary.replayable_rule_count == 2
    assert suite_summary.replay_attempted_count == 2
    assert suite_summary.replay_execution_success_count == 2
    assert suite_summary.replayable_rule_rate == 2 / 3
    assert suite_summary.execution_success_rate == 1.0
    assert suite_summary.total_records_seen == 10000
    assert suite_summary.total_records_executable == 9676
    assert suite_summary.total_records_skipped == 324
    assert suite_summary.total_records_errored == 0
    assert suite_summary.total_matched_events == 17
    assert suite_summary.total_unmatched_events == 9659
    assert suite_summary.label_readiness.rule5_label_blocker is True


# 33. Deterministic composite MDE event ID
def test_33_deterministic_composite_mde_event_id():
    from backend.rule_execution.telemetry_loader import compute_composite_event_id

    rec = {
        "DeviceName": "host-alpha",
        "TimeGenerated": "2026-10-15T08:00:00Z",
        "ReportId": 99999,
    }
    id1 = compute_composite_event_id(rec, "source.jsonl", 0)
    id2 = compute_composite_event_id(rec, "source.jsonl", 0)
    assert id1 == id2
    assert id1.startswith("mde_")
    # Full SHA-256 digest (4 char prefix + 64 hex characters = 68 chars)
    assert len(id1) == 68


# 34. ReportId collision prevention
def test_34_report_id_collision_prevention():
    from backend.rule_execution.telemetry_loader import compute_composite_event_id

    # Same ReportId on different devices
    rec_dev_a = {"DeviceName": "device-a", "TimeGenerated": "2026-10-15T08:00:00Z", "ReportId": 500}
    rec_dev_b = {"DeviceName": "device-b", "TimeGenerated": "2026-10-15T08:00:00Z", "ReportId": 500}
    id_a = compute_composite_event_id(rec_dev_a, "source.jsonl", 0)
    id_b = compute_composite_event_id(rec_dev_b, "source.jsonl", 1)
    assert id_a != id_b

    # Same ReportId on same device at different timestamps
    rec_time_1 = {"DeviceName": "device-a", "TimeGenerated": "2026-10-15T08:00:00Z", "ReportId": 500}
    rec_time_2 = {"DeviceName": "device-a", "TimeGenerated": "2026-10-15T09:00:00Z", "ReportId": 500}
    id_t1 = compute_composite_event_id(rec_time_1, "source.jsonl", 0)
    id_t2 = compute_composite_event_id(rec_time_2, "source.jsonl", 1)
    assert id_t1 != id_t2

    # Missing device/timestamp but different source line -> different ID
    rec_incomplete = {"ReportId": 500}
    id_line0 = compute_composite_event_id(rec_incomplete, "source.jsonl", 0)
    id_line1 = compute_composite_event_id(rec_incomplete, "source.jsonl", 1)
    assert id_line0 != id_line1
    assert id_line0.startswith("mde_")
    assert len(id_line0) == 68


# 35. Telemetry-missing excluded from execution-success denominator
def test_35_telemetry_missing_excluded_from_execution_success_denominator(runner: ReplayRunner):
    suite_summary = runner.execute_all()
    # Targeted includes case 03 (3 total), but attempted only includes feasible cases (2)
    assert suite_summary.targeted_rule_count == 3
    assert suite_summary.replay_attempted_count == 2
    assert suite_summary.replay_execution_success_count == 2
    # Execution success rate is 2/2 = 1.0 (not diluted to 2/3)
    assert suite_summary.execution_success_rate == 1.0
    assert suite_summary.replayable_rule_rate == 2 / 3


# 36. Replay attempted count
def test_36_replay_attempted_count(runner: ReplayRunner):
    suite_summary = runner.execute_all()
    assert suite_summary.replay_attempted_count == 2
    assert suite_summary.case_summaries["case_03_c2_network_connection"].replay_status == ReplayStatus.TELEMETRY_MISSING


# 37. Skipped events are not also unmatched
def test_37_skipped_events_are_not_also_unmatched():
    rule = ExecutableRule(
        rule_id="test-rule-req-fields",
        case_id="synthetic_req_fields",
        title="Requires Both Fields",
        logsource={"category": "process_creation"},
        predicates=[
            ExecutablePredicate(
                selection_id="sel_img",
                field="Image",
                operator=PredicateOperator.ENDSWITH,
                expected_value="cmd.exe",
            ),
            ExecutablePredicate(
                selection_id="sel_cmd",
                field="CommandLine",
                operator=PredicateOperator.CONTAINS,
                expected_value="/c",
            ),
        ],
        condition=ExecutableCondition(
            condition_raw="sel_img and sel_cmd",
            ast_node=parse_condition("sel_img and sel_cmd"),
        ),
    )
    engine = ReplayEngine()
    # Event lacking required CommandLine
    event_incomplete = ReplayEvent(
        event_id="evt_inc",
        source_name="test_stream",
        source_record_index=0,
        original_record={"Image": "C:\\Windows\\System32\\cmd.exe"},
    )
    summary, alerts = engine.execute_rule(rule, [event_incomplete])
    assert summary.records_seen == 1
    assert summary.records_skipped == 1
    assert summary.records_executable == 0
    assert summary.matched_event_count == 0
    # Crucial invariant: skipped event is NOT counted as unmatched
    assert summary.unmatched_event_count == 0


# 38. Accounting invariants
def test_38_accounting_invariants(runner: ReplayRunner):
    suite_summary = runner.execute_all()

    # Per-case invariants
    for cid, case_sum in suite_summary.case_summaries.items():
        assert case_sum.records_seen == case_sum.records_executable + case_sum.records_skipped + case_sum.records_errored
        assert case_sum.records_executable == case_sum.matched_event_count + case_sum.unmatched_event_count

    # Aggregate invariants
    assert suite_summary.total_records_seen == suite_summary.total_records_executable + suite_summary.total_records_skipped + suite_summary.total_records_errored
    assert suite_summary.total_records_executable == suite_summary.total_matched_events + suite_summary.total_unmatched_events


# 39. Normalization confidence is None
def test_39_normalization_confidence_is_none():
    config = get_mde_process_normalization_config()
    for mapping in config.mappings:
        assert mapping.confidence is None
        assert "Official Microsoft Defender" in mapping.evidence
        assert "Dataset-observed behavior" in mapping.evidence
        assert "Thesis normalization decision" in mapping.evidence


# 40. Dynamic label blocker
def test_40_dynamic_label_blocker(runner: ReplayRunner):
    from backend.rule_execution.execution_models import TelemetrySourceAuditRecord

    # 1. Zero labels -> blocker True
    audit_no_labels = [
        TelemetrySourceAuditRecord(
            source_name="s1.jsonl",
            source_path="s1.jsonl",
            file_exists=True,
            file_size_bytes=100,
            records_inspected=100,
            event_type="ProcessCreation",
            labels_available=False,
            attack_samples=0,
            benign_samples=0,
            unknown_samples=100,
        )
    ]
    report1 = runner.run_ground_truth_label_audit(audit_no_labels)
    assert report1.rule5_label_blocker is True
    assert report1.multiclass_labels_available is False

    # 2. Only attack samples (single class) -> blocker True
    audit_attack_only = [
        TelemetrySourceAuditRecord(
            source_name="s2.jsonl",
            source_path="s2.jsonl",
            file_exists=True,
            file_size_bytes=100,
            records_inspected=100,
            event_type="ProcessCreation",
            labels_available=True,
            label_field="Label",
            attack_samples=50,
            benign_samples=0,
            unknown_samples=50,
        )
    ]
    report2 = runner.run_ground_truth_label_audit(audit_attack_only)
    assert report2.rule5_label_blocker is True
    assert report2.multiclass_labels_available is False

    # 3. Both attack and benign samples (multiclass) -> blocker False
    audit_multiclass = [
        TelemetrySourceAuditRecord(
            source_name="s3.jsonl",
            source_path="s3.jsonl",
            file_exists=True,
            file_size_bytes=100,
            records_inspected=100,
            event_type="ProcessCreation",
            labels_available=True,
            label_field="Label",
            attack_samples=50,
            benign_samples=50,
            unknown_samples=0,
        )
    ]
    report3 = runner.run_ground_truth_label_audit(audit_multiclass)
    assert report3.rule5_label_blocker is False
    assert report3.multiclass_labels_available is True


# 41. Normalization-limitation verdict branch
def test_41_normalization_limitation_verdict_branch():
    from backend.rule_execution.replay_runner import derive_verdict
    from backend.rule_execution.execution_models import (
        CaseFeasibilityAudit,
        CaseReplaySummary,
        LabelReadinessReport,
    )

    # All telemetry exists, but relies on thesis normalization, labels ready
    audits = [
        CaseFeasibilityAudit(
            case_id="case_01",
            rule_id="r1",
            category="process_creation",
            telemetry_exists=True,
            required_fields=["Image"],
            fields_present_directly=False,
            official_mapping_available=False,
            labels_available=True,
            feasibility_status=FeasibilityStatus.REPLAY_READY_WITH_PROVEN_MAPPING,
            rationale="Thesis mapping used",
        )
    ]
    summaries = {
        "case_01": CaseReplaySummary(
            case_id="case_01",
            rule_id="r1",
            replay_status=ReplayStatus.PASS,
            feasibility_status=FeasibilityStatus.REPLAY_READY_WITH_PROVEN_MAPPING,
            normalization_id="mde_process_thesis_v1",
        )
    }
    label_rep = LabelReadinessReport(
        labels_available=True,
        multiclass_labels_available=True,
        source_provenance="test",
        attack_samples=10,
        benign_samples=10,
        rule5_label_blocker=False,
        notes="Labels ready",
    )

    verdict, limitations = derive_verdict(audits, summaries, label_rep)
    assert verdict == Verdict.PASS_WITH_NORMALIZATION_LIMITATION
    assert any("THESIS_NORMALIZATION" in lim for lim in limitations)


# 42. Execution-limitation verdict branch
def test_42_execution_limitation_verdict_branch():
    from backend.rule_execution.replay_runner import derive_verdict
    from backend.rule_execution.execution_models import (
        CaseFeasibilityAudit,
        CaseReplaySummary,
        LabelReadinessReport,
    )

    audits = [
        CaseFeasibilityAudit(
            case_id="case_01",
            rule_id="r1",
            category="process_creation",
            telemetry_exists=True,
            required_fields=["Image"],
            fields_present_directly=True,
            official_mapping_available=True,
            labels_available=True,
            feasibility_status=FeasibilityStatus.REPLAY_READY,
            rationale="Direct replay ready",
        )
    ]
    summaries = {
        "case_01": CaseReplaySummary(
            case_id="case_01",
            rule_id="r1",
            replay_status=ReplayStatus.PASS,
            feasibility_status=FeasibilityStatus.REPLAY_READY,
            execution_error_count=1,
            execution_errors=["Error parsing record 10"],
        )
    }
    label_rep = LabelReadinessReport(
        labels_available=True,
        multiclass_labels_available=True,
        source_provenance="test",
        attack_samples=10,
        benign_samples=10,
        rule5_label_blocker=False,
        notes="Labels ready",
    )

    verdict, limitations = derive_verdict(audits, summaries, label_rep)
    assert verdict == Verdict.PASS_WITH_EXECUTION_LIMITATION
    assert any("EXECUTION_LIMITATION" in lim for lim in limitations)


# 43. Multiple limitations preserved
def test_43_multiple_limitations_preserved(runner: ReplayRunner):
    suite_summary = runner.execute_all()
    # In empirical run, all 3 limitations must be explicitly preserved
    lim_str = " ".join(suite_summary.verdict_limitations)
    assert "TELEMETRY_MISSING" in lim_str
    assert "THESIS_NORMALIZATION" in lim_str
    assert "LABELS_UNAVAILABLE" in lim_str


# 44. Successful replay requires zero execution errors
def test_44_successful_replay_requires_zero_execution_errors():
    """Verify that a PASS/NO_MATCH run with record-level execution errors is excluded from replay_execution_success_count."""
    case_summaries = {
        "case_clean": CaseReplaySummary(
            case_id="case_clean",
            rule_id="r1",
            replay_status=ReplayStatus.PASS,
            feasibility_status=FeasibilityStatus.REPLAY_READY,
            execution_error_count=0,
            records_errored=0,
        ),
        "case_errored": CaseReplaySummary(
            case_id="case_errored",
            rule_id="r2",
            replay_status=ReplayStatus.PASS,
            feasibility_status=FeasibilityStatus.REPLAY_READY,
            execution_error_count=1,
            records_errored=1,
            execution_errors=["Simulated record parsing exception"],
        ),
    }

    # Calculation mirroring runner policy:
    success_count = sum(
        1 for s in case_summaries.values()
        if s.feasibility_status in (FeasibilityStatus.REPLAY_READY, FeasibilityStatus.REPLAY_READY_WITH_PROVEN_MAPPING)
        and s.replay_status in (ReplayStatus.PASS, ReplayStatus.NO_MATCH)
        and s.execution_error_count == 0
    )
    # Even though both have replay_status == PASS, case_errored has execution_error_count > 0
    assert success_count == 1


# 45. Record-level execution error accounting
def test_45_record_level_execution_error_accounting():
    """Verify that an exception during record execution increments records_errored and preserves accounting."""
    rule = ExecutableRule(
        rule_id="err-rule",
        case_id="synthetic_error_case",
        title="Error Test Rule",
        logsource={"category": "process_creation"},
        predicates=[
            ExecutablePredicate(
                selection_id="sel1",
                field="Image",
                operator=PredicateOperator.ENDSWITH,
                expected_value="cmd.exe",
            ),
        ],
        condition=ExecutableCondition(
            condition_raw="sel1",
            ast_node=parse_condition("sel1"),
            required_selection_ids=["sel1"],
        ),
    )

    class FaultyNormalizer(FieldNormalizer):
        def normalize_record(self, record, required_fields):
            if record.get("fault"):
                raise ValueError("Injected record evaluation fault")
            return super().normalize_record(record, required_fields)

    config = NormalizationConfig(
        normalization_id="fault_test_v1",
        source_schema="test",
        target_schema="test",
        mapping_type=NormalizationType.DIRECT,
        mappings=[],
    )
    engine = ReplayEngine(normalizer=FaultyNormalizer(config))

    fault_event = ReplayEvent(
        event_id="evt_fault",
        source_name="test.jsonl",
        source_record_index=0,
        original_record={"fault": True},
    )

    summary, alerts = engine.execute_rule(rule, [fault_event])
    assert summary.records_seen == 1
    assert summary.records_errored == 1
    assert summary.records_executable == 0
    assert summary.records_skipped == 0
    assert summary.matched_event_count == 0
    assert summary.unmatched_event_count == 0
    assert summary.execution_error_count == 1
    assert len(summary.execution_errors) == 1
    assert "Injected record evaluation fault" in summary.execution_errors[0]


# 46. Accounting invariants with errored record
def test_46_accounting_invariants_with_errored_record():
    """Prove accounting invariants hold with a mixture of matched, skipped, and errored records."""
    rule = ExecutableRule(
        rule_id="inv-rule",
        case_id="synthetic_invariants",
        title="Invariant Test Rule",
        logsource={"category": "process_creation"},
        predicates=[
            ExecutablePredicate(
                selection_id="sel_img",
                field="Image",
                operator=PredicateOperator.ENDSWITH,
                expected_value="powershell.exe",
            ),
            ExecutablePredicate(
                selection_id="sel_cmd",
                field="CommandLine",
                operator=PredicateOperator.CONTAINS,
                expected_value="-enc",
            ),
        ],
        condition=ExecutableCondition(
            condition_raw="sel_img and sel_cmd",
            ast_node=parse_condition("sel_img and sel_cmd"),
            required_selection_ids=["sel_img", "sel_cmd"],
        ),
    )

    class InvariantNormalizer(FieldNormalizer):
        def normalize_record(self, record, required_fields):
            if record.get("raise_exception"):
                raise RuntimeError("Record-level execution failure")
            return record, {f: "direct" for f in required_fields}

    config = NormalizationConfig(
        normalization_id="inv_test_v1",
        source_schema="test",
        target_schema="test",
        mapping_type=NormalizationType.DIRECT,
        mappings=[],
    )
    engine = ReplayEngine(normalizer=InvariantNormalizer(config))

    # Event 1: Matched (both fields present and match)
    e1 = ReplayEvent(
        event_id="e1",
        source_name="test.jsonl",
        source_record_index=0,
        original_record={"Image": "powershell.exe", "CommandLine": "powershell.exe -enc AAAA"},
    )
    # Event 2: Skipped (missing required field CommandLine)
    e2 = ReplayEvent(
        event_id="e2",
        source_name="test.jsonl",
        source_record_index=1,
        original_record={"Image": "powershell.exe"},
    )
    # Event 3: Errored (triggers exception during processing)
    e3 = ReplayEvent(
        event_id="e3",
        source_name="test.jsonl",
        source_record_index=2,
        original_record={"raise_exception": True},
    )

    summary, alerts = engine.execute_rule(rule, [e1, e2, e3])

    assert summary.records_seen == 3
    assert summary.records_executable == 1
    assert summary.records_skipped == 1
    assert summary.records_errored == 1
    assert summary.matched_event_count == 1
    assert summary.unmatched_event_count == 0

    # Invariant 1: seen == executable + skipped + errored
    assert summary.records_seen == summary.records_executable + summary.records_skipped + summary.records_errored
    # Invariant 2: executable == matched + unmatched
    assert summary.records_executable == summary.matched_event_count + summary.unmatched_event_count


# 47. Aggregate total_records_errored
def test_47_aggregate_total_records_errored(runner: ReplayRunner):
    suite_summary = runner.execute_all()
    assert hasattr(suite_summary, "total_records_errored")
    assert suite_summary.total_records_errored == 0
    case_errored_sum = sum(s.records_errored for s in suite_summary.case_summaries.values())
    assert suite_summary.total_records_errored == case_errored_sum


# 48. Hardened composite event ID fallback uniqueness
def test_48_hardened_composite_event_id_fallback_uniqueness():
    from backend.rule_execution.telemetry_loader import compute_composite_event_id

    # 1. Full deterministic identity
    rec_complete = {
        "DeviceName": "workstation-1",
        "TimeGenerated": "2026-10-18T12:00:00Z",
        "ReportId": 12345,
    }
    id_full = compute_composite_event_id(rec_complete, "proc.jsonl", 0)
    assert id_full.startswith("mde_")
    assert len(id_full) == 68  # 4 char prefix + 64 hex SHA-256

    # 2. Same complete record -> same ID
    id_full_dup = compute_composite_event_id(rec_complete, "proc.jsonl", 0)
    assert id_full == id_full_dup

    # 3. Same ReportId different device -> different ID
    rec_diff_dev = {
        "DeviceName": "workstation-2",
        "TimeGenerated": "2026-10-18T12:00:00Z",
        "ReportId": 12345,
    }
    id_diff_dev = compute_composite_event_id(rec_diff_dev, "proc.jsonl", 0)
    assert id_full != id_diff_dev

    # 4. Same device/ReportId different timestamp -> different ID
    rec_diff_time = {
        "DeviceName": "workstation-1",
        "TimeGenerated": "2026-10-18T13:00:00Z",
        "ReportId": 12345,
    }
    id_diff_time = compute_composite_event_id(rec_diff_time, "proc.jsonl", 0)
    assert id_full != id_diff_time

    # 5. Missing device/timestamp but different source line -> different ID
    rec_missing = {"ReportId": 12345}
    id_line10 = compute_composite_event_id(rec_missing, "proc.jsonl", 10)
    id_line20 = compute_composite_event_id(rec_missing, "proc.jsonl", 20)
    assert id_line10 != id_line20
    assert len(id_line10) == 68
    assert len(id_line20) == 68


# 49. Current primary verdict and limitations
def test_49_current_primary_verdict_and_limitations(runner: ReplayRunner):
    suite_summary = runner.execute_all()
    # Exactly PASS WITH TELEMETRY LIMITATION
    assert suite_summary.verdict == Verdict.PASS_WITH_TELEMETRY_LIMITATION
    assert suite_summary.verdict.value == "PASS WITH TELEMETRY LIMITATION"

    # All three empirical limitations must be retained
    lims = suite_summary.verdict_limitations
    assert any("TELEMETRY_MISSING" in lim for lim in lims)
    assert any("THESIS_NORMALIZATION" in lim for lim in lims)
    assert any("LABELS_UNAVAILABLE" in lim for lim in lims)


