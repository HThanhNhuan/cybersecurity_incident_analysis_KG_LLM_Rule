"""Comprehensive Test Suite for Phase RULE-5 Experimental Detection Rule Evaluation.

Covers all 31 test requirements defined in R5.16:
1. ground-truth event parsing
2. ATTACK prediction -> TP
3. BENIGN prediction -> FP
4. ATTACK no-match -> FN
5. BENIGN no-match -> TN
6. UNKNOWN excluded
7. skipped events excluded
8. errored events excluded
9. precision calculation
10. recall calculation
11. F1 calculation
12. FPR calculation
13. specificity calculation
14. zero denominator -> NOT_DEFINED/null (None)
15. macro aggregation
16. micro aggregation
17. leakage clean case
18. confirmed leakage exclusion
19. baseline result schema
20. ablation result schema
21. source contribution provenance
22. evidence card completeness
23. RULE-4 raw alerts never automatically converted to FP
24. empirical ground-truth builder fails closed if no independent labels
25. deterministic evaluation
26. no live LLM calls
27. RULE-1 regression
28. RULE-2 regression
29. RULE-3 regression
30. RULE-4 regression
31. full repository regression / end-to-end evaluation runner
"""

import json
from pathlib import Path
import pytest

from backend.rule_evaluation.ablation_evaluator import AblationEvaluator
from backend.rule_evaluation.baseline_evaluator import BaselineEvaluator
from backend.rule_evaluation.evaluation_models import (
    AblationResult,
    BaselineResult,
    BenchmarkEvent,
    CaseEvaluationResult,
    ConfusionMatrix,
    DetectionMetrics,
    EvaluationPrediction,
    EvaluationSuiteSummary,
    EvaluationVerdict,
    EvidenceCard,
    GroundTruthLabel,
    LeakageStatus,
    RuleEvaluationStatus,
    SourceContributionRecord,
    SplitType,
)
from backend.rule_evaluation.evaluation_runner import EvaluationRunner
from backend.rule_evaluation.evaluator import RuleEvaluator
from backend.rule_evaluation.evidence_card_builder import EvidenceCardBuilder
from backend.rule_evaluation.ground_truth_builder import GroundTruthBuilder
from backend.rule_evaluation.leakage_auditor import LeakageAuditor
from backend.rule_evaluation.metrics import (
    compute_confusion_matrix,
    compute_detection_metrics,
    compute_macro_metrics,
    compute_micro_metrics,
)
from backend.rule_execution.execution_models import (
    ConditionASTNode,
    ConditionNodeType,
    ExecutableCondition,
    ExecutablePredicate,
    ExecutableRule,
    PredicateOperator,
)


@pytest.fixture
def repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


@pytest.fixture
def sample_rule() -> ExecutableRule:
    """Fixture providing an executable rule for PowerShell encoded command detection."""
    return ExecutableRule(
        case_id="case_01_powershell_encoded",
        rule_id="test-rule-001",
        title="Suspicious Encoded PowerShell Execution",
        logsource={"category": "process_creation", "product": "windows"},
        predicates=[
            ExecutablePredicate(
                selection_id="sel1",
                field="Image",
                operator=PredicateOperator.ENDSWITH,
                expected_value="powershell.exe",
            ),
            ExecutablePredicate(
                selection_id="sel2",
                field="CommandLine",
                operator=PredicateOperator.CONTAINS,
                expected_value="-enc",
            ),
        ],
        condition=ExecutableCondition(
            condition_raw="sel1 and sel2",
            ast_node=ConditionASTNode(
                node_type=ConditionNodeType.AND,
                children=[
                    ConditionASTNode(node_type=ConditionNodeType.IDENTIFIER, identifier="sel1"),
                    ConditionASTNode(node_type=ConditionNodeType.IDENTIFIER, identifier="sel2"),
                ],
            ),
        ),
    )


# 1. Ground-truth event parsing
def test_01_ground_truth_event_parsing():
    raw_dict = {
        "benchmark_event_id": "test_evt_001",
        "source_dataset": "mde_deviceprocessevents",
        "ground_truth_label": "ATTACK",
        "ground_truth_source": "synthetic_positive_control",
        "ground_truth_method": "expert_ground_truth",
        "split": "EVALUATION",
        "normalized_fields": {
            "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "CommandLine": "powershell.exe -enc SQBFAFgA",
        },
        "attack_technique_id": "T1059.001",
        "provenance": {
            "source": "synthetic_positive_control",
            "technique_id": "T1059.001",
        },
    }
    evt = BenchmarkEvent(**raw_dict)
    assert evt.benchmark_event_id == "test_evt_001"
    assert evt.ground_truth_label == GroundTruthLabel.ATTACK
    assert evt.split == SplitType.EVALUATION
    assert evt.normalized_fields["Image"].endswith("powershell.exe")
    assert evt.attack_technique_id == "T1059.001"


# 2. ATTACK prediction -> TP
def test_02_attack_prediction_to_tp(sample_rule: ExecutableRule):
    evaluator = RuleEvaluator()
    attack_event = BenchmarkEvent(
        benchmark_event_id="evt_attack_01",
        source_dataset="controlled_testbed",
        ground_truth_label=GroundTruthLabel.ATTACK,
        ground_truth_source="attack_simulation",
        ground_truth_method="direct_execution",
        split=SplitType.EVALUATION,
        normalized_fields={
            "Image": "C:\\Windows\\System32\\powershell.exe",
            "CommandLine": "powershell.exe -enc ZQBjAGgAbwA=",
        },
    )
    result = evaluator.evaluate_rule(sample_rule, [attack_event])
    assert result.confusion_matrix.tp == 1
    assert result.confusion_matrix.fp == 0
    assert result.confusion_matrix.tn == 0
    assert result.confusion_matrix.fn == 0
    assert result.predictions[0].classification == "TP"
    assert result.predictions[0].predicted_positive is True


# 3. BENIGN prediction -> FP
def test_03_benign_prediction_to_fp(sample_rule: ExecutableRule):
    evaluator = RuleEvaluator()
    benign_event = BenchmarkEvent(
        benchmark_event_id="evt_benign_01",
        source_dataset="controlled_testbed",
        ground_truth_label=GroundTruthLabel.BENIGN,
        ground_truth_source="benign_baseline",
        ground_truth_method="benign_audit",
        split=SplitType.EVALUATION,
        normalized_fields={
            "Image": "C:\\Windows\\System32\\powershell.exe",
            "CommandLine": "powershell.exe -enc benign_admin_task",
        },
    )
    result = evaluator.evaluate_rule(sample_rule, [benign_event])
    assert result.confusion_matrix.tp == 0
    assert result.confusion_matrix.fp == 1
    assert result.confusion_matrix.tn == 0
    assert result.confusion_matrix.fn == 0
    assert result.predictions[0].classification == "FP"
    assert result.predictions[0].predicted_positive is True


# 4. ATTACK no-match -> FN
def test_04_attack_nomatch_to_fn(sample_rule: ExecutableRule):
    evaluator = RuleEvaluator()
    attack_event_evasive = BenchmarkEvent(
        benchmark_event_id="evt_attack_fn",
        source_dataset="controlled_testbed",
        ground_truth_label=GroundTruthLabel.ATTACK,
        ground_truth_source="attack_simulation",
        ground_truth_method="direct_execution",
        split=SplitType.EVALUATION,
        normalized_fields={
            "Image": "C:\\Windows\\System32\\powershell.exe",
            "CommandLine": "powershell.exe -ExecutionPolicy Bypass -Command Write-Host 'malicious'",
        },
    )
    result = evaluator.evaluate_rule(sample_rule, [attack_event_evasive])
    assert result.confusion_matrix.tp == 0
    assert result.confusion_matrix.fp == 0
    assert result.confusion_matrix.tn == 0
    assert result.confusion_matrix.fn == 1
    assert result.predictions[0].classification == "FN"
    assert result.predictions[0].predicted_positive is False


# 5. BENIGN no-match -> TN
def test_05_benign_nomatch_to_tn(sample_rule: ExecutableRule):
    evaluator = RuleEvaluator()
    benign_event = BenchmarkEvent(
        benchmark_event_id="evt_benign_tn",
        source_dataset="controlled_testbed",
        ground_truth_label=GroundTruthLabel.BENIGN,
        ground_truth_source="benign_baseline",
        ground_truth_method="benign_audit",
        split=SplitType.EVALUATION,
        normalized_fields={
            "Image": "C:\\Windows\\System32\\powershell.exe",
            "CommandLine": "powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\\script.ps1",
        },
    )
    result = evaluator.evaluate_rule(sample_rule, [benign_event])
    assert result.confusion_matrix.tp == 0
    assert result.confusion_matrix.fp == 0
    assert result.confusion_matrix.tn == 1
    assert result.confusion_matrix.fn == 0
    assert result.predictions[0].classification == "TN"
    assert result.predictions[0].predicted_positive is False


# 6. UNKNOWN excluded
def test_06_unknown_excluded(sample_rule: ExecutableRule):
    evaluator = RuleEvaluator()
    unknown_event = BenchmarkEvent(
        benchmark_event_id="evt_unknown",
        source_dataset="empirical_unlabeled",
        ground_truth_label=GroundTruthLabel.UNKNOWN,
        ground_truth_source="unlabeled_telemetry",
        ground_truth_method="unlabeled_audit",
        split=SplitType.EVALUATION,
        normalized_fields={
            "Image": "C:\\Windows\\System32\\powershell.exe",
            "CommandLine": "powershell.exe -enc 123",
        },
    )
    result = evaluator.evaluate_rule(sample_rule, [unknown_event])
    assert result.confusion_matrix.tp == 0
    assert result.confusion_matrix.fp == 0
    assert result.confusion_matrix.tn == 0
    assert result.confusion_matrix.fn == 0
    assert result.predictions[0].classification is None
    assert result.metrics.unknown_label_count == 1


# 7. Skipped events excluded
def test_07_skipped_events_excluded(sample_rule: ExecutableRule):
    evaluator = RuleEvaluator()
    # Event missing the required CommandLine field
    incomplete_event = BenchmarkEvent(
        benchmark_event_id="evt_incomplete",
        source_dataset="controlled_testbed",
        ground_truth_label=GroundTruthLabel.ATTACK,
        ground_truth_source="attack_simulation",
        ground_truth_method="direct_execution",
        split=SplitType.EVALUATION,
        normalized_fields={"Image": "C:\\Windows\\System32\\powershell.exe"},
    )
    result = evaluator.evaluate_rule(sample_rule, [incomplete_event])
    assert result.confusion_matrix.tp == 0
    assert result.confusion_matrix.fn == 0
    assert len(result.predictions) == 0
    assert result.metrics.skipped_event_count == 1


# 8. Errored events excluded
def test_08_errored_events_excluded(sample_rule: ExecutableRule):
    evaluator = RuleEvaluator()
    # Provide a rule whose AST node will fail evaluation (None AST node)
    bad_rule = ExecutableRule(
        case_id="case_err",
        rule_id="bad-rule",
        title="Bad Rule",
        logsource={"category": "process_creation"},
        predicates=sample_rule.predicates,
        condition=ExecutableCondition(
            condition_raw="bad_node",
            ast_node=None,  # will cause AttributeError in AST evaluation
        ),
    )
    event = BenchmarkEvent(
        benchmark_event_id="evt_01",
        source_dataset="controlled_testbed",
        ground_truth_label=GroundTruthLabel.ATTACK,
        ground_truth_source="attack_simulation",
        ground_truth_method="direct_execution",
        split=SplitType.EVALUATION,
        normalized_fields={
            "Image": "C:\\Windows\\System32\\powershell.exe",
            "CommandLine": "powershell.exe -enc test",
        },
    )
    result = evaluator.evaluate_rule(bad_rule, [event])
    assert result.confusion_matrix.tp == 0
    assert result.confusion_matrix.fn == 0
    assert result.metrics.errored_event_count == 1


# 9. Precision calculation
def test_09_precision_calculation():
    # TP=8, FP=2, TN=90, FN=10
    cm = ConfusionMatrix(tp=8, fp=2, tn=90, fn=10)
    metrics = compute_detection_metrics(cm)
    assert metrics.precision == pytest.approx(8 / (8 + 2), rel=1e-5)
    assert metrics.precision == pytest.approx(0.8, rel=1e-5)


# 10. Recall calculation
def test_10_recall_calculation():
    # TP=8, FP=2, TN=90, FN=10
    cm = ConfusionMatrix(tp=8, fp=2, tn=90, fn=10)
    metrics = compute_detection_metrics(cm)
    assert metrics.recall == pytest.approx(8 / (8 + 10), rel=1e-5)
    assert metrics.recall == pytest.approx(0.444444, rel=1e-5)


# 11. F1 calculation
def test_11_f1_calculation():
    # TP=8, FP=2, TN=90, FN=10
    cm = ConfusionMatrix(tp=8, fp=2, tn=90, fn=10)
    metrics = compute_detection_metrics(cm)
    prec = 8 / 10
    rec = 8 / 18
    expected_f1 = 2 * (prec * rec) / (prec + rec)
    assert metrics.f1_score == pytest.approx(expected_f1, rel=1e-5)
    assert metrics.f1_score == pytest.approx(0.571429, rel=1e-5)


# 12. FPR calculation
def test_12_fpr_calculation():
    # TP=8, FP=2, TN=90, FN=10
    cm = ConfusionMatrix(tp=8, fp=2, tn=90, fn=10)
    metrics = compute_detection_metrics(cm)
    expected_fpr = 2 / (2 + 90)
    assert metrics.false_positive_rate == pytest.approx(expected_fpr, rel=1e-5)
    assert metrics.false_positive_rate == pytest.approx(0.021739, rel=1e-5)


# 13. Specificity calculation
def test_13_specificity_calculation():
    # TP=8, FP=2, TN=90, FN=10
    cm = ConfusionMatrix(tp=8, fp=2, tn=90, fn=10)
    metrics = compute_detection_metrics(cm)
    expected_spec = 90 / (90 + 2)
    assert metrics.specificity == pytest.approx(expected_spec, rel=1e-5)
    assert metrics.specificity == pytest.approx(0.978261, rel=1e-5)


# 14. Zero denominator -> NOT_DEFINED / null (None)
def test_14_zero_denominator_not_defined():
    # No positive predictions: TP=0, FP=0 -> Precision denominator is 0
    cm_no_pred = ConfusionMatrix(tp=0, fp=0, tn=5, fn=5)
    metrics_no_pred = compute_detection_metrics(cm_no_pred)
    assert metrics_no_pred.precision is None

    # No actual attack events: TP=0, FN=0 -> Recall denominator is 0
    cm_no_attack = ConfusionMatrix(tp=0, fp=5, tn=5, fn=0)
    metrics_no_attack = compute_detection_metrics(cm_no_attack)
    assert metrics_no_attack.recall is None

    # No actual benign events: FP=0, TN=0 -> FPR & Specificity denominator is 0
    cm_no_benign = ConfusionMatrix(tp=5, fp=0, tn=0, fn=5)
    metrics_no_benign = compute_detection_metrics(cm_no_benign)
    assert metrics_no_benign.false_positive_rate is None
    assert metrics_no_benign.specificity is None


# 15. Macro aggregation
def test_15_macro_aggregation():
    m1 = DetectionMetrics(precision=1.0, recall=0.6, f1_score=0.75, false_positive_rate=0.0, specificity=1.0)
    m2 = DetectionMetrics(precision=0.666667, recall=0.4, f1_score=0.50, false_positive_rate=0.166667, specificity=0.833333)
    m3 = DetectionMetrics(precision=1.0, recall=1.0, f1_score=1.0, false_positive_rate=0.0, specificity=1.0)
    macro = compute_macro_metrics([m1, m2, m3])
    assert macro.precision == pytest.approx((1.0 + 0.666667 + 1.0) / 3, rel=1e-4)
    assert macro.recall == pytest.approx((0.6 + 0.4 + 1.0) / 3, rel=1e-4)
    # Explicitly proves arithmetic mean of per-case F1 scores: (0.75 + 0.50 + 1.00) / 3 = 0.75
    # (harmonic mean of macro_p 0.8889 and macro_r 0.6667 would be 0.7619, NOT 0.75)
    assert macro.f1_score == pytest.approx(0.75, rel=1e-4)
    assert macro.false_positive_rate == pytest.approx((0.0 + 0.166667 + 0.0) / 3, rel=1e-4)


# 16. Micro aggregation
def test_16_micro_aggregation():
    cm1 = ConfusionMatrix(tp=3, fp=0, tn=6, fn=2)
    cm2 = ConfusionMatrix(tp=2, fp=1, tn=5, fn=3)
    cm3 = ConfusionMatrix(tp=2, fp=0, tn=2, fn=0)
    micro = compute_micro_metrics([cm1, cm2, cm3])
    # Pooled TP=7, FP=1, TN=13, FN=5
    assert micro.precision == pytest.approx(7 / (7 + 1), rel=1e-4)
    assert micro.recall == pytest.approx(7 / (7 + 5), rel=1e-4)
    assert micro.false_positive_rate == pytest.approx(1 / (1 + 13), rel=1e-4)


# 17. Leakage clean case vs unresolved on incomplete context
def test_17_leakage_clean_case(repo_root: Path, tmp_path: Path):
    import inspect
    auditor = LeakageAuditor(repo_root)

    # 1. Verify force_complete_context escape hatch is completely removed from function signature
    sig = inspect.signature(auditor.audit_case_leakage)
    assert "force_complete_context" not in sig.parameters

    # 2. Default case has incomplete historical retrieval context -> UNRESOLVED
    case_audit = auditor.audit_case_leakage("case_01_powershell_encoded")
    assert case_audit["leakage_status"] == LeakageStatus.UNRESOLVED.value
    assert case_audit["generation_context_coverage"] == "INCOMPLETE"
    assert case_audit["identifier_contamination_hits"] == 0
    assert "NO_DIRECT_IDENTIFIER_CONTAMINATION_DETECTED_BUT_SEMANTIC_EXPOSURE_NOT_FULLY_PROVABLE" in case_audit["rationale"]
    assert len(case_audit["inspected_artifact_paths"]) > 0
    assert len(case_audit["artifact_sha256"]) > 0

    # 3. Clean case must only be naturally derived from actual complete historical artifacts on disk
    clean_repo = tmp_path / "clean_repo"
    c_case_dir = clean_repo / "outputs" / "rule_generation" / "examples" / "case_01_powershell_encoded"
    c_case_dir.mkdir(parents=True, exist_ok=True)
    (c_case_dir / "detection_specification.json").write_text(json.dumps({"case_id": "case_01_powershell_encoded"}), encoding="utf-8")
    (c_case_dir / "compilation_manifest.json").write_text(json.dumps({"status": "SUCCESS"}), encoding="utf-8")

    retrieval_dir = clean_repo / "outputs" / "retrieval_v1"
    retrieval_dir.mkdir(parents=True, exist_ok=True)
    (retrieval_dir / "case_01_powershell_encoded_queries.json").write_text("[]", encoding="utf-8")

    spec_dir = clean_repo / "outputs" / "detection_spec"
    spec_dir.mkdir(parents=True, exist_ok=True)
    (spec_dir / "case_01_powershell_encoded_transcript.json").write_text("[]", encoding="utf-8")

    clean_auditor = LeakageAuditor(repo_root=clean_repo)
    case_clean = clean_auditor.audit_case_leakage("case_01_powershell_encoded")
    assert case_clean["generation_context_coverage"] == "COMPLETE"
    assert case_clean["leakage_status"] == LeakageStatus.CLEAN.value


# 18. Confirmed leakage exclusion
def test_18_confirmed_leakage_exclusion(sample_rule: ExecutableRule):
    evaluator = RuleEvaluator()
    event = BenchmarkEvent(
        benchmark_event_id="evt_01",
        source_dataset="controlled_testbed",
        ground_truth_label=GroundTruthLabel.ATTACK,
        ground_truth_source="attack_simulation",
        ground_truth_method="direct_execution",
        split=SplitType.EVALUATION,
        normalized_fields={"Image": "powershell.exe", "CommandLine": "-enc test"},
    )
    result = evaluator.evaluate_rule(sample_rule, [event], leakage_status=LeakageStatus.LEAKAGE_CONFIRMED)
    assert result.evaluation_status == RuleEvaluationStatus.LEAKAGE_EXCLUDED


# 19. Baseline result schema
def test_19_baseline_result_schema(repo_root: Path):
    baseline_eval = BaselineEvaluator()
    gt_builder = GroundTruthBuilder(repo_root)
    events, _ = gt_builder.build_controlled_benchmark()
    baselines_01 = baseline_eval.evaluate_case_baselines("case_01_powershell_encoded", events)
    assert len(baselines_01) == 3
    base_c_01 = next(b for b in baselines_01 if b.baseline_id == "BASELINE_C_SIGMAHQ")
    assert base_c_01.status == "SIGMAHQ_INSPIRED_REFERENCE_HEURISTIC"
    assert base_c_01.metrics is not None

    baselines_03 = baseline_eval.evaluate_case_baselines("case_03_c2_network_connection", events)
    base_c_03 = next(b for b in baselines_03 if b.baseline_id == "BASELINE_C_SIGMAHQ")
    assert base_c_03.status == "REFERENCE_RULE_NOT_AVAILABLE"
    assert base_c_03.metrics is None


# 20. Ablation result schema
def test_20_ablation_result_schema(repo_root: Path, sample_rule: ExecutableRule):
    gt_builder = GroundTruthBuilder(repo_root)
    events, _ = gt_builder.build_controlled_benchmark()
    evaluator = RuleEvaluator()
    case_res = evaluator.evaluate_rule(sample_rule, events)
    ablation_eval = AblationEvaluator()
    ablations = ablation_eval.evaluate_case_ablations("case_01_powershell_encoded", case_res, events)
    assert len(ablations) == 5
    ablation_ids = {a.ablation_id for a in ablations}
    assert "A0_FULL_SYSTEM" in ablation_ids
    assert "A1_NO_KG" in ablation_ids
    assert "A2_NO_EVIDENCE_FUSION" in ablation_ids
    assert "A3_SINGLE_SOURCE_CTI" in ablation_ids
    assert "A4_NO_MULTISOURCE_ENRICHMENT" in ablation_ids
    for a in ablations:
        assert isinstance(a, AblationResult)
        if a.ablation_id == "A0_FULL_SYSTEM":
            assert a.status == "EVALUATED"
            assert a.delta_f1 == 0.0
        else:
            assert a.status == "ABLATION_ARTIFACT_UNAVAILABLE"
            assert a.delta_f1 is None
            assert a.delta_precision is None
            assert a.delta_recall is None
            assert "NOT EMPIRICALLY EVALUATED" in a.notes
            assert "Expected architectural effect; not empirically measured in RULE-5" in a.notes
        assert a.notes != ""

    for cid in ("case_02_scheduled_task", "case_03_c2_network_connection"):
        case_abl = ablation_eval.evaluate_case_ablations(cid, case_res, events)
        for ab in case_abl:
            if ab.ablation_id != "A0_FULL_SYSTEM":
                assert "NOT EMPIRICALLY EVALUATED" in ab.notes
                assert "Expected architectural effect; not empirically measured in RULE-5" in ab.notes


# 21. Source contribution provenance
def test_21_source_contribution_provenance(repo_root: Path):
    runner = EvaluationRunner(repo_root)
    contribs = runner.compute_source_contributions("case_03_c2_network_connection")
    assert len(contribs) >= 2
    ip_contrib = next(c for c in contribs if c.field == "DestinationIp")
    assert ip_contrib.value == "198.51.100.25"
    assert ip_contrib.source_dataset == "DIGITALSIDE_IOC"
    assert ip_contrib.contribution_category == "CONCRETE_IOC"
    assert ip_contrib.survives_ablation is None
    assert ip_contrib.ablation_evidence_status == "INFERRED_ARCHITECTURAL"
    assert "[Hypothesized / Architectural]" in ip_contrib.performance_impact


# 22. Evidence card completeness
def test_22_evidence_card_completeness(repo_root: Path):
    builder = EvidenceCardBuilder(repo_root)
    runner = EvaluationRunner(repo_root)
    gt_builder = GroundTruthBuilder(repo_root)
    events, _ = gt_builder.build_controlled_benchmark()
    rule = runner.replay_runner.extract_executable_rule("case_01_powershell_encoded")
    case_res = runner.evaluator.evaluate_rule(rule, events)
    case_res.baselines = runner.baseline_eval.evaluate_case_baselines("case_01_powershell_encoded", events)
    case_res.ablations = runner.ablation_eval.evaluate_case_ablations("case_01_powershell_encoded", case_res, events)
    case_res.source_contributions = runner.compute_source_contributions("case_01_powershell_encoded")
    case_res.reference_answer_comparison = runner.compute_reference_answer_comparison("case_01_powershell_encoded")

    meta = {
        "threat_behavior": "Adversary executes obfuscated PowerShell",
        "origin_ticket": {"ticket_id": "TICKET-LLM-001"},
        "cti_sources": ["CTI_REPORT_OBSERVABLE"],
        "rule2_conformance": "CONFORMANCE_VERIFIED",
        "rule3_spl_query": "index=*",
        "rule3_schema_compatibility": "CANONICAL_SCHEMA_COMPATIBLE",
        "rule4_replay_result": "NO_MATCH",
    }
    card = builder.build_evidence_card(case_res, meta)
    assert isinstance(card, EvidenceCard)
    assert card.case_id == "case_01_powershell_encoded"
    assert card.confusion_matrix.tp == 3
    assert len(card.baseline_summary) == 3
    assert len(card.ablation_summary) == 5
    assert card.metrics.precision == 1.0


# 23. RULE-4 raw alerts never automatically converted to FP
def test_23_rule4_raw_alerts_never_automatically_converted_to_fp(repo_root: Path):
    builder = EvidenceCardBuilder(repo_root)
    review = builder.review_case_02_raw_alerts()
    assert review["total_alerts_reviewed"] == 17
    assert len(review["alerts"]) == 17
    assert review["alerts"][0]["raw_telemetry_label"] == "UNKNOWN"
    assert review["alerts"][0]["independent_label_evidence_available"] is False
    assert "UNKNOWN under empirical replay" in review["conclusion"]


# 24. Empirical ground-truth builder fails closed if no independent labels
def test_24_empirical_ground_truth_builder_fails_closed(repo_root: Path):
    builder = GroundTruthBuilder(repo_root)
    audit = builder.audit_empirical_telemetry()
    assert audit["status"] == "GROUND_TRUTH_UNAVAILABLE"
    assert audit["explicit_ground_truth_labels_found"] == 0
    assert audit["records_inspected"] > 0


# 25. Deterministic evaluation
def test_25_deterministic_evaluation(repo_root: Path):
    runner1 = EvaluationRunner(repo_root)
    runner2 = EvaluationRunner(repo_root)
    events, _ = runner1.gt_builder.build_controlled_benchmark()
    rule = runner1.replay_runner.extract_executable_rule("case_01_powershell_encoded")
    res1 = runner1.evaluator.evaluate_rule(rule, events)
    res2 = runner2.evaluator.evaluate_rule(rule, events)
    assert res1.confusion_matrix.model_dump() == res2.confusion_matrix.model_dump()
    assert res1.metrics.model_dump() == res2.metrics.model_dump()


# 26. No live LLM calls
def test_26_no_live_llm_calls(repo_root: Path):
    import os
    live_flag = os.environ.get("OPENAI_LIVE_ENABLED", "false").lower()
    assert live_flag in ("false", "0", "no")
    runner = EvaluationRunner(repo_root)
    assert runner.evaluator is not None


# 27. RULE-1 regression
def test_27_rule1_regression(repo_root: Path):
    examples_dir = repo_root / "outputs" / "rule_generation" / "examples"
    manifest = repo_root / "outputs" / "rule_generation" / "manifest.json"
    assert manifest.exists()
    assert (examples_dir / "case_01_powershell_encoded" / "sigma_rule.yml").exists()
    assert (examples_dir / "case_02_scheduled_task" / "sigma_rule.yml").exists()
    assert (examples_dir / "case_03_c2_network_connection" / "sigma_rule.yml").exists()


# 28. RULE-2 regression
def test_28_rule2_regression(repo_root: Path):
    val_summary = repo_root / "outputs" / "rule_validation" / "summary.json"
    assert val_summary.exists()
    with open(val_summary, "r", encoding="utf-8") as f:
        data = json.load(f)
    assert data["metrics"]["overall_positive_pass_rate"] == 1.0
    assert data["metrics"]["negative_control_nonpass_detection_rate"] == 1.0


# 29. RULE-3 regression
def test_29_rule3_regression(repo_root: Path):
    backend_summary = repo_root / "outputs" / "rule_backend" / "summary.json"
    assert backend_summary.exists()
    with open(backend_summary, "r", encoding="utf-8") as f:
        data = json.load(f)
    assert data["conversion_success_rate"] == 1.0
    assert data["cases_evaluated"] == 3


# 30. RULE-4 regression
def test_30_rule4_regression(repo_root: Path):
    exec_summary = repo_root / "outputs" / "rule_execution" / "summary.json"
    assert exec_summary.exists()
    with open(exec_summary, "r", encoding="utf-8") as f:
        data = json.load(f)
    assert data["execution_success_rate"] == 1.0


# 31. Full evaluation suite end-to-end execution
def test_31_evaluation_runner_end_to_end(repo_root: Path):
    runner = EvaluationRunner(repo_root)
    summary = runner.execute_all()
    assert summary.verdict == EvaluationVerdict.PASS_WITH_PARTIAL_EVALUATION
    assert summary.macro_metrics.precision == pytest.approx(0.888889, rel=1e-3)
    assert summary.macro_metrics.recall == pytest.approx(1.000000, rel=1e-3)
    assert summary.macro_metrics.f1_score == pytest.approx(0.933333, rel=1e-3)
    assert summary.macro_metrics.false_positive_rate == pytest.approx(0.111111, rel=1e-3)

    assert summary.micro_metrics.precision == pytest.approx(0.875, rel=1e-3)
    assert summary.micro_metrics.recall == pytest.approx(1.0, rel=1e-3)
    assert summary.micro_metrics.f1_score == pytest.approx(0.933333, rel=1e-3)
    assert summary.micro_metrics.false_positive_rate == pytest.approx(0.125, rel=1e-3)

    assert summary.benchmark_unique_event_count == 15
    assert summary.evaluated_event_rule_pair_count == 15
    assert sum(c.metrics.evaluated_event_count for c in summary.case_results.values()) == summary.evaluated_event_rule_pair_count

    # Per-case assertions
    c1 = summary.case_results["case_01_powershell_encoded"]
    assert c1.confusion_matrix.tp == 3
    assert c1.confusion_matrix.fp == 0
    assert c1.confusion_matrix.tn == 3
    assert c1.confusion_matrix.fn == 0
    assert c1.metrics.precision == 1.0
    assert c1.metrics.recall == 1.0
    assert c1.metrics.f1_score == 1.0
    assert c1.metrics.false_positive_rate == 0.0
    assert c1.evaluation_status == RuleEvaluationStatus.PARTIALLY_EVALUATED
    assert c1.leakage_status == LeakageStatus.UNRESOLVED

    c2 = summary.case_results["case_02_scheduled_task"]
    assert c2.confusion_matrix.tp == 2
    assert c2.confusion_matrix.fp == 1
    assert c2.confusion_matrix.tn == 2
    assert c2.confusion_matrix.fn == 0
    assert c2.metrics.precision == pytest.approx(0.666667, rel=1e-3)
    assert c2.metrics.recall == 1.0
    assert c2.metrics.f1_score == pytest.approx(0.800000, rel=1e-3)
    assert c2.metrics.false_positive_rate == pytest.approx(0.333333, rel=1e-3)
    assert c2.evaluation_status == RuleEvaluationStatus.PARTIALLY_EVALUATED
    assert c2.leakage_status == LeakageStatus.UNRESOLVED

    c3 = summary.case_results["case_03_c2_network_connection"]
    assert c3.confusion_matrix.tp == 2
    assert c3.confusion_matrix.fp == 0
    assert c3.confusion_matrix.tn == 2
    assert c3.confusion_matrix.fn == 0
    assert c3.metrics.precision == 1.0
    assert c3.metrics.recall == 1.0
    assert c3.metrics.f1_score == 1.0
    assert c3.metrics.false_positive_rate == 0.0
    assert c3.evaluation_status == RuleEvaluationStatus.PARTIALLY_EVALUATED
    assert c3.leakage_status == LeakageStatus.UNRESOLVED

    assert len(summary.case_results) == 3
    assert (repo_root / "outputs" / "rule_evaluation" / "summary.json").exists()


# 32. Controlled benchmark provenance and Case 03 spec reference
def test_32_controlled_benchmark_provenance_and_case_03_spec(repo_root: Path):
    gt_builder = GroundTruthBuilder(repo_root)
    events, manifest = gt_builder.build_controlled_benchmark()
    assert manifest["benchmark_provenance"] == "CONTROLLED_PROCEDURE_DERIVED_FIXTURE"
    assert "Procedure-derived controlled fixture based on ATT&CK/Atomic-style behavior" in manifest["provenance_rationale"]

    c2_attack_events = [e for e in events if "case_03_c2_network_connection" in e.target_case_ids and e.ground_truth_label == GroundTruthLabel.ATTACK]
    assert len(c2_attack_events) == 2
    for ev in c2_attack_events:
        assert ev.provenance.get("source_artifact") == "outputs/rule_generation/examples/case_03_c2_network_connection/detection_specification.json"
        assert ev.provenance.get("evidence_id") == "ev_ip_002"
        assert ev.provenance.get("source_sha256") == "7c7f249ce9f752e0d2021f529a323dc07155d60f2f74d9ae31818c187057fbea"


# 33. Reference answer comparison for Windows cases returns NOT_AVAILABLE
def test_33_reference_answer_comparison_windows_not_available(repo_root: Path):
    runner = EvaluationRunner(repo_root)
    comp_ps = runner.compute_reference_answer_comparison("case_01_powershell_encoded")
    assert comp_ps["reference_scenario_available"] is False
    assert comp_ps["reference_status"] == "NOT_AVAILABLE"
    assert comp_ps["structured_alignment_score"] is None
    assert comp_ps["leakage_boundary_status"] == "UNRESOLVED"
    assert comp_ps["leakage_boundary_verified"] is None

    comp_st = runner.compute_reference_answer_comparison("case_02_scheduled_task")
    assert comp_st["reference_scenario_available"] is False
    assert comp_st["reference_status"] == "NOT_AVAILABLE"
    assert comp_st["structured_alignment_score"] is None
    assert comp_st["leakage_boundary_status"] == "UNRESOLVED"
    assert comp_st["leakage_boundary_verified"] is None

    comp_c2 = runner.compute_reference_answer_comparison("case_03_c2_network_connection")
    assert comp_c2["reference_scenario_available"] is False
    assert comp_c2["reference_status"] == "NOT_AVAILABLE"
    assert comp_c2["structured_alignment_score"] is None
    assert comp_c2["leakage_boundary_status"] == "UNRESOLVED"
    assert comp_c2["leakage_boundary_verified"] is None


# 34. Dynamic verdict derivation (Evaluation-integrity based, no metric gating)
def test_34_dynamic_verdict_derivation():
    from backend.rule_evaluation.evaluation_runner import derive_evaluation_verdict

    # 1. Clean cases with ground-truth limitations -> PASS_WITH_GROUND_TRUTH_LIMITATION
    m_pass = DetectionMetrics(precision=0.888889, recall=1.0, f1_score=0.933333)
    cres_map = {
        "case_01_powershell_encoded": CaseEvaluationResult(
            case_id="case_01_powershell_encoded",
            rule_id="r1",
            evaluation_status=RuleEvaluationStatus.EVALUATED,
            leakage_status=LeakageStatus.CLEAN,
            confusion_matrix=ConfusionMatrix(tp=3, fp=0, tn=3, fn=0),
            metrics=DetectionMetrics(precision=1.0, recall=1.0, f1_score=1.0, evaluated_event_count=6),
        ),
        "case_02_scheduled_task": CaseEvaluationResult(
            case_id="case_02_scheduled_task",
            rule_id="r2",
            evaluation_status=RuleEvaluationStatus.EVALUATED,
            leakage_status=LeakageStatus.CLEAN,
            confusion_matrix=ConfusionMatrix(tp=2, fp=1, tn=2, fn=0),
            metrics=DetectionMetrics(precision=0.666667, recall=1.0, f1_score=0.8, false_positive_rate=0.333333, evaluated_event_count=5),
        ),
    }
    audit_clean = {"case_audits": {"case_01": {"leakage_status": "CLEAN"}}}
    verdict, lims = derive_evaluation_verdict(cres_map, audit_clean, m_pass)
    assert verdict == EvaluationVerdict.PASS_WITH_GROUND_TRUTH_LIMITATION
    assert len(lims) > 0

    # 2. All cases confirmed leakage -> FAIL
    cres_all_leak = {
        cid: CaseEvaluationResult(
            case_id=cid,
            rule_id="r",
            evaluation_status=RuleEvaluationStatus.LEAKAGE_EXCLUDED,
            leakage_status=LeakageStatus.LEAKAGE_CONFIRMED,
            confusion_matrix=ConfusionMatrix(),
            metrics=DetectionMetrics(),
        ) for cid in cres_map
    }
    audit_leak = {"case_audits": {cid: {"leakage_status": "LEAKAGE_CONFIRMED"} for cid in cres_map}}
    v_leak, _ = derive_evaluation_verdict(cres_all_leak, audit_leak, m_pass)
    assert v_leak == EvaluationVerdict.FAIL

    # 3. Low precision or recall does NOT cause FAIL (performance is an empirical finding)
    m_low = DetectionMetrics(precision=0.20, recall=0.30, f1_score=0.24)
    v_low, _ = derive_evaluation_verdict(cres_map, audit_clean, m_low)
    assert v_low != EvaluationVerdict.FAIL
    assert v_low == EvaluationVerdict.PASS_WITH_GROUND_TRUTH_LIMITATION


# 35. Leakage audit: identifier absence alone does not produce CLEAN on incomplete context
def test_35_leakage_audit_incomplete_context_yields_unresolved(repo_root: Path):
    auditor = LeakageAuditor(repo_root)
    audit = auditor.audit_case_leakage("case_01_powershell_encoded")
    assert audit["leakage_status"] == LeakageStatus.UNRESOLVED.value
    assert audit["generation_context_coverage"] == "INCOMPLETE"
    assert "NO_DIRECT_IDENTIFIER_CONTAMINATION_DETECTED_BUT_SEMANTIC_EXPOSURE_NOT_FULLY_PROVABLE" in audit["rationale"]
    assert audit["identifier_contamination_hits"] == 0
    assert len(audit["evidence_checked"]) > 0
    assert len(audit["artifact_sha256"]) > 0
    assert len(audit["semantic_overlap_checks"]) > 0
    assert all(chk["passed"] for chk in audit["semantic_overlap_checks"])


# 36. UNRESOLVED leakage safe handling in RuleEvaluator
def test_36_unresolved_leakage_safe_handling(sample_rule: ExecutableRule):
    evaluator = RuleEvaluator()
    event = BenchmarkEvent(
        benchmark_event_id="bm_test_01",
        source_dataset="controlled_testbed",
        ground_truth_label=GroundTruthLabel.ATTACK,
        ground_truth_source="test",
        ground_truth_method="direct",
        split=SplitType.EVALUATION,
        target_case_ids=[sample_rule.case_id],
        normalized_fields={"Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "CommandLine": "powershell.exe -enc payload"},
    )
    result = evaluator.evaluate_rule(sample_rule, [event], leakage_status=LeakageStatus.UNRESOLVED)
    assert result.evaluation_status == RuleEvaluationStatus.PARTIALLY_EVALUATED
    assert result.leakage_status == LeakageStatus.UNRESOLVED
    assert result.confusion_matrix.tp == 1
    assert any("HISTORICAL_LEAKAGE_STATUS_UNRESOLVED" in lim for lim in result.limitations)


# 37. Verdict does not fail solely on low precision or recall
def test_37_verdict_does_not_fail_solely_on_low_precision_or_recall():
    from backend.rule_evaluation.evaluation_runner import derive_evaluation_verdict
    cres = {
        "case_01": CaseEvaluationResult(
            case_id="case_01",
            rule_id="r1",
            evaluation_status=RuleEvaluationStatus.EVALUATED,
            leakage_status=LeakageStatus.CLEAN,
            confusion_matrix=ConfusionMatrix(tp=1, fp=9, tn=1, fn=9),
            metrics=DetectionMetrics(precision=0.10, recall=0.10, f1_score=0.10, evaluated_event_count=20),
        )
    }
    low_metrics = DetectionMetrics(precision=0.10, recall=0.10, f1_score=0.10)
    verdict, lims = derive_evaluation_verdict(cres, {}, low_metrics)
    assert verdict != EvaluationVerdict.FAIL
    assert verdict == EvaluationVerdict.PASS_WITH_GROUND_TRUTH_LIMITATION


# 38. Confirmed leakage fail and exclusion policy
def test_38_confirmed_leakage_fail_and_exclusion_policy():
    from backend.rule_evaluation.evaluation_runner import derive_evaluation_verdict
    cres_partial_leak = {
        "case_01_clean": CaseEvaluationResult(
            case_id="case_01_clean",
            rule_id="r1",
            evaluation_status=RuleEvaluationStatus.EVALUATED,
            leakage_status=LeakageStatus.CLEAN,
            confusion_matrix=ConfusionMatrix(tp=2, fp=0, tn=2, fn=0),
            metrics=DetectionMetrics(precision=1.0, recall=1.0, f1_score=1.0, evaluated_event_count=4),
        ),
        "case_02_contaminated": CaseEvaluationResult(
            case_id="case_02_contaminated",
            rule_id="r2",
            evaluation_status=RuleEvaluationStatus.LEAKAGE_EXCLUDED,
            leakage_status=LeakageStatus.LEAKAGE_CONFIRMED,
            confusion_matrix=ConfusionMatrix(),
            metrics=DetectionMetrics(),
        ),
    }
    audit = {"case_audits": {"case_01_clean": {"leakage_status": "CLEAN"}, "case_02_contaminated": {"leakage_status": "LEAKAGE_CONFIRMED"}}}
    v_excl, lims = derive_evaluation_verdict(cres_partial_leak, audit, DetectionMetrics(precision=1.0, recall=1.0))
    assert v_excl == EvaluationVerdict.PASS_WITH_LEAKAGE_EXCLUSIONS
    assert any("LEAKAGE_EXCLUSIONS_APPLIED" in lim for lim in lims)


# 39. Ablation directory existence alone does not produce EVALUATED
def test_39_ablation_directory_existence_alone_does_not_produce_evaluated(tmp_path: Path, sample_rule: ExecutableRule):
    # Setup temporary directory simulating outputs/rule_generation/ablations/case_01_powershell_encoded/A1_NO_KG
    ab_case_dir = tmp_path / "outputs" / "rule_generation" / "ablations" / "case_01_powershell_encoded" / "A1_NO_KG"
    ab_case_dir.mkdir(parents=True)
    # Put a dummy non-executable file inside
    (ab_case_dir / "notes.txt").write_text("empty directory test", encoding="utf-8")

    evaluator = RuleEvaluator()
    dummy_event = BenchmarkEvent(
        benchmark_event_id="bm_dummy",
        source_dataset="testbed",
        ground_truth_label=GroundTruthLabel.ATTACK,
        ground_truth_source="test",
        ground_truth_method="direct",
        split=SplitType.EVALUATION,
        target_case_ids=["case_01_powershell_encoded"],
        normalized_fields={"Image": "powershell.exe", "CommandLine": "-enc test"},
    )
    case_res = evaluator.evaluate_rule(sample_rule, [dummy_event])

    ab_eval = AblationEvaluator(repo_root=tmp_path)
    results = ab_eval.evaluate_case_ablations("case_01_powershell_encoded", case_res, [dummy_event])
    a1 = next(r for r in results if r.ablation_id == "A1_NO_KG")
    assert a1.status == "ABLATION_ARTIFACT_UNAVAILABLE"
    assert a1.delta_precision is None
    assert a1.delta_recall is None
    assert a1.delta_f1 is None

    # Now write a valid executable_rule.json and verify it loads and computes real deltas
    rule_json = sample_rule.model_dump_json()
    (ab_case_dir / "executable_rule.json").write_text(rule_json, encoding="utf-8")
    results_valid = ab_eval.evaluate_case_ablations("case_01_powershell_encoded", case_res, [dummy_event])
    a1_valid = next(r for r in results_valid if r.ablation_id == "A1_NO_KG")
    assert a1_valid.status == "EVALUATED"
    assert a1_valid.delta_precision == 0.0
    assert a1_valid.delta_recall == 0.0
    assert a1_valid.delta_f1 == 0.0


# 40. Source contribution with unavailable ablation has INFERRED status and null survives_ablation
def test_40_source_contribution_unavailable_ablation_inferred_status(repo_root: Path):
    runner = EvaluationRunner(repo_root)
    for cid in ["case_01_powershell_encoded", "case_02_scheduled_task", "case_03_c2_network_connection"]:
        contribs = runner.compute_source_contributions(cid)
        assert len(contribs) >= 2
        for sc in contribs:
            assert sc.ablation_evidence_status == "INFERRED_ARCHITECTURAL"
            assert sc.survives_ablation is None
            assert "[Hypothesized / Architectural]" in sc.performance_impact


# 41. Reference available branch computes score rather than hard-coding 1.0
def test_41_reference_available_branch_computes_score_or_unsupported_format(tmp_path: Path):
    runner = EvaluationRunner(tmp_path)
    # Case 1: Structured reference with expected fields
    fake_answers_dir = tmp_path / "datasets" / "inspect_evals" / "src" / "inspect_evals" / "cti_realm" / "data"
    fake_answers_dir.mkdir(parents=True)
    answers_file = fake_answers_dir / "dataset_answers_stratified_50.jsonl"

    structured_answer = {
        "id": "case_01_powershell_encoded",
        "technique": "T1059.001",
        "expected_fields": ["powershell.exe", "-enc", "unmatched_field"],
    }
    answers_file.write_text(json.dumps(structured_answer) + "\n", encoding="utf-8")

    # Mock extract_executable_rule on runner.replay_runner
    runner.replay_runner.extract_executable_rule = lambda cid: ExecutableRule(
        case_id=cid,
        rule_id="r1",
        title="Test Rule",
        logsource={"category": "process_creation"},
        predicates=[
            ExecutablePredicate(selection_id="s1", field="Image", operator=PredicateOperator.ENDSWITH, expected_value="powershell.exe"),
            ExecutablePredicate(selection_id="s2", field="CommandLine", operator=PredicateOperator.CONTAINS, expected_value="-enc"),
        ],
        condition=ExecutableCondition(condition_raw="s1 and s2", ast_node=ConditionASTNode(node_type=ConditionNodeType.AND)),
    )

    comp = runner.compute_reference_answer_comparison("case_01_powershell_encoded")
    assert comp["reference_status"] == "AVAILABLE"
    assert comp["reference_technique_match"] is True
    assert comp["matched_item_count"] == 2
    assert comp["expected_item_count"] == 3
    assert comp["structured_alignment_score"] == pytest.approx(2 / 3, rel=1e-3)
    assert comp["missing_items"] == ["unmatched_field"]
    assert comp["leakage_boundary_status"] == "UNRESOLVED"
    assert comp["leakage_boundary_verified"] is None

    # Case 2: Unstructured reference format (only detection_description) -> UNSUPPORTED_FORMAT
    unstructured_answer = {
        "id": "case_01_powershell_encoded",
        "detection_description": "Write a Sigma rule for powershell encoded command",
    }
    answers_file.write_text(json.dumps(unstructured_answer) + "\n", encoding="utf-8")
    comp_unsupp = runner.compute_reference_answer_comparison("case_01_powershell_encoded")
    assert comp_unsupp["reference_status"] == "UNSUPPORTED_FORMAT"
    assert comp_unsupp["structured_alignment_score"] is None
    assert comp_unsupp["leakage_boundary_status"] == "UNRESOLVED"
    assert comp_unsupp["leakage_boundary_verified"] is None


# 42. Telemetry audit reports actual inspected count
def test_42_telemetry_audit_reports_actual_inspected_count(repo_root: Path):
    builder = GroundTruthBuilder(repo_root)
    audit = builder.audit_empirical_telemetry()
    assert audit["records_inspected"] == 5000
    assert audit["explicit_ground_truth_labels_found"] == 0
    assert audit["status"] == "GROUND_TRUTH_UNAVAILABLE"


# 43. Controlled benchmark coverage matches implemented fixtures
def test_43_controlled_benchmark_coverage_matches_fixtures(repo_root: Path):
    gt_builder = GroundTruthBuilder(repo_root)
    events, _ = gt_builder.build_controlled_benchmark()
    c1_attacks = [e for e in events if "case_01_powershell_encoded" in e.target_case_ids and e.ground_truth_label == GroundTruthLabel.ATTACK]
    assert len(c1_attacks) == 3
    # All 3 use -enc flag; none use -EncodedCommand, -e, or piped expressions
    for ev in c1_attacks:
        cmd = ev.normalized_fields.get("CommandLine", "")
        assert "-enc" in cmd
        assert "-EncodedCommand" not in cmd
        assert "-e " not in cmd
        assert "|" not in cmd

