"""Unit tests for Behavioral Robustness Evaluation (Phase APP-5.7 / ROBUSTNESS).

Verifies the core scientific and methodological requirements:
1. Original event match against authoritative rule.
2. Positive variant match (e.g. uppercase -ENC, full -EncodedCommand).
3. Positive variant miss -> classified as False Negative with failure category.
4. Benign event does not match rule -> True Negative (not False Positive).
5. Per-group recall computation (syntax, formatting, path, ioc).
6. Zero denominator handling (empty group returns 0.0 without division by zero).
7. Robustness gap calculation (1.0 - variant_recall).
8. Failure taxonomy classification (OPTION_LITERAL_OVERFIT, PATH_OVERFIT, BENIGN_ARGUMENT_COLLISION).
9. Evaluation isolation metadata enforcement.
10. Serialization and artifact generation (CSV, JSON, Markdown).
11. Execution path provenance audit (predicate reconstruction vs direct compiled Sigma execution).
12. Slash parameter (/enc) runtime verification metadata.
13. Sensitivity denominator recalculation (hyphen-only subset).
14. Baseline provenance naming ("Minimal Literal-Match Robustness Baseline").
15. Elimination of "lower bound" claims in generated documentation.
"""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any, Dict, List
import pytest

from backend.analysis.behavioral_robustness_evaluator import (
    BehavioralRobustnessEvaluator,
    BehavioralRobustnessSummary,
    LiteralDependencyAudit,
    LiteralDependencyRisk,
    RobustnessFailureCategory,
    RobustnessVariant,
    VariantEvaluationRecord,
    VariantGroup,
)
from backend.rule_execution.execution_models import (
    ExecutableCondition,
    ExecutablePredicate,
    ExecutableRule,
    PredicateOperator,
)
from backend.rule_execution.predicate_evaluator import parse_condition


@pytest.fixture
def sample_rule() -> ExecutableRule:
    """Create a frozen executable rule mimicking LR-WIN-PS-001."""
    predicates = [
        ExecutablePredicate(
            selection_id="sel_image",
            field="Image",
            operator=PredicateOperator.ENDSWITH,
            expected_value="powershell.exe",
            case_sensitive=False,
        ),
        ExecutablePredicate(
            selection_id="sel_cmd",
            field="CommandLine",
            operator=PredicateOperator.CONTAINS,
            expected_value="-enc",
            case_sensitive=False,
        ),
    ]
    raw_cond = "sel_image and sel_cmd"
    ast = parse_condition(raw_cond)
    cond = ExecutableCondition(
        condition_raw=raw_cond,
        ast_node=ast,
        required_selection_ids=["sel_cmd", "sel_image"],
    )
    return ExecutableRule(
        rule_id="test_rule_powershell_001",
        case_id="case_01_powershell_encoded",
        title="Suspicious Encoded PowerShell Execution",
        logsource={"category": "process_creation", "product": "windows", "service": "sysmon"},
        predicates=predicates,
        condition=cond,
    )


@pytest.fixture
def evaluator() -> BehavioralRobustnessEvaluator:
    repo_root = Path(__file__).resolve().parent.parent
    return BehavioralRobustnessEvaluator(repo_root=repo_root)


# ==============================================================================
# TEST CASES
# ==============================================================================


def test_01_original_event_matches_authoritative_rule(evaluator: BehavioralRobustnessEvaluator, sample_rule: ExecutableRule):
    """Test 1: Original canonical procedure event matches authoritative rule predicates."""
    detected = evaluator.evaluate_original_case(sample_rule)
    assert detected is True


def test_02_positive_variant_matches_rule(evaluator: BehavioralRobustnessEvaluator, sample_rule: ExecutableRule):
    """Test 2: Positive variant (e.g. uppercase -ENC, full -EncodedCommand) matches rule."""
    var_upper = RobustnessVariant(
        variant_id="VAR-UPPER",
        base_case_id="case_01_powershell_encoded",
        variant_group=VariantGroup.CASING_FORMATTING.value,
        description="Uppercase test",
        expected_label="MALICIOUS",
        behavior_preserved=True,
        changed_dimension="all_uppercase_casing",
        event={
            "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\POWERSHELL.EXE",
            "CommandLine": "POWERSHELL.EXE -ENC SQBFAFgAIAA=",
        },
    )
    rec = evaluator.evaluate_variant(sample_rule, var_upper)
    assert rec.predicted_match is True
    assert rec.correct is True
    assert rec.failure_category == RobustnessFailureCategory.NONE.value


def test_03_positive_variant_miss_classified_as_fn(evaluator: BehavioralRobustnessEvaluator, sample_rule: ExecutableRule):
    """Test 3: Positive variant miss is classified as False Negative with OPTION_LITERAL_OVERFIT."""
    var_short = RobustnessVariant(
        variant_id="VAR-SHORT",
        base_case_id="case_01_powershell_encoded",
        variant_group=VariantGroup.SYNTAX_VARIATION.value,
        description="Abbreviated -e flag",
        expected_label="MALICIOUS",
        behavior_preserved=True,
        changed_dimension="flag_abbreviation_single_char",
        event={
            "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "CommandLine": "powershell.exe -e SQBFAFgAIAA=",
        },
    )
    rec = evaluator.evaluate_variant(sample_rule, var_short)
    assert rec.predicted_match is False
    assert rec.correct is False
    assert rec.failure_category == RobustnessFailureCategory.OPTION_LITERAL_OVERFIT.value


def test_04_benign_event_does_not_match_rule(evaluator: BehavioralRobustnessEvaluator, sample_rule: ExecutableRule):
    """Test 4: Benign administrative event produces True Negative (predicted_match=False, correct=True)."""
    var_benign = RobustnessVariant(
        variant_id="VAR-BENIGN",
        base_case_id="case_01_powershell_encoded",
        variant_group=VariantGroup.HARD_NEGATIVE.value,
        description="Routine Get-Process cmdlet",
        expected_label="BENIGN",
        behavior_preserved=False,
        changed_dimension="benign_admin_cmdlet",
        event={
            "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "CommandLine": "powershell.exe Get-Process",
        },
    )
    rec = evaluator.evaluate_variant(sample_rule, var_benign)
    assert rec.predicted_match is False
    assert rec.correct is True
    assert rec.failure_category == RobustnessFailureCategory.NONE.value


def test_05_per_group_recall_computation(evaluator: BehavioralRobustnessEvaluator):
    """Test 5: Verifies per-group recall calculation across syntax, formatting, path, ioc."""
    variants = evaluator.build_powershell_variant_dataset()
    rule, _ = evaluator.load_authoritative_powershell_rule()

    # Pre-evaluate expected outcomes
    records = [evaluator.evaluate_variant(rule, v) for v in variants]
    pos_records = [r for r in records if r.expected_label == "MALICIOUS"]

    def group_rec(g: str) -> float:
        grecs = [r for r in pos_records if r.variant_group == g]
        return sum(1 for r in grecs if r.predicted_match) / len(grecs)

    syntax_rec = group_rec(VariantGroup.SYNTAX_VARIATION.value)
    fmt_rec = group_rec(VariantGroup.CASING_FORMATTING.value)
    path_rec = group_rec(VariantGroup.EXECUTABLE_PATH_VARIATION.value)
    ioc_rec = group_rec(VariantGroup.IOC_PAYLOAD_VARIATION.value)

    # In our dataset:
    # Syntax: 1 match out of 4 (-EncodedCommand matches; -e, -ec, /enc miss) -> 0.25
    assert syntax_rec == pytest.approx(0.25, abs=1e-3)
    # Formatting: 4 matches out of 4 (case-insensitive + padding) -> 1.0
    assert fmt_rec == 1.0
    # Path: 3 matches out of 4 (system32, syswow64, relative match; pwsh.exe misses) -> 0.75
    assert path_rec == pytest.approx(0.75, abs=1e-3)
    # IOC: 4 matches out of 4 (all payloads match) -> 1.0
    assert ioc_rec == 1.0


def test_06_zero_denominator_handling(evaluator: BehavioralRobustnessEvaluator):
    """Test 6: Empty groups or variant lists return 0.0 safely without division by zero."""
    res = evaluator.evaluate_minimal_literal_match_baseline([])
    assert res["recall"] == 0.0
    assert res["hard_negative_fpr"] == 0.0


def test_07_robustness_gap_calculation(evaluator: BehavioralRobustnessEvaluator, tmp_path: Path):
    """Test 7: Robustness gap is computed strictly as 1.0 - variant_recall when original case detected."""
    summary = evaluator.run_robustness_experiment(output_dir=tmp_path)
    assert summary.original_case_detected is True
    expected_gap = round(1.0 - summary.variant_recall, 4)
    assert summary.robustness_gap == expected_gap
    # With 12 matches out of 16 positives -> recall = 0.75 -> gap = 0.25
    assert summary.variant_recall == 0.75
    assert summary.robustness_gap == 0.25


def test_08_failure_taxonomy_classification(evaluator: BehavioralRobustnessEvaluator, sample_rule: ExecutableRule):
    """Test 8: Verifies classification into PATH_OVERFIT, OPTION_LITERAL_OVERFIT, and BENIGN_ARGUMENT_COLLISION."""
    # 1. Path Overfit (pwsh.exe)
    var_pwsh = RobustnessVariant(
        variant_id="V-PWSH",
        base_case_id="case_01",
        variant_group=VariantGroup.EXECUTABLE_PATH_VARIATION.value,
        description="pwsh test",
        expected_label="MALICIOUS",
        behavior_preserved=True,
        changed_dimension="powershell_core_binary",
        event={"Image": r"C:\Program Files\PowerShell\7\pwsh.exe", "CommandLine": "pwsh.exe -enc aGVsbG8="},
    )
    rec1 = evaluator.evaluate_variant(sample_rule, var_pwsh)
    assert rec1.failure_category == RobustnessFailureCategory.PATH_OVERFIT.value

    # 2. Option Literal Overfit (/enc)
    var_slash = RobustnessVariant(
        variant_id="V-SLASH",
        base_case_id="case_01",
        variant_group=VariantGroup.SYNTAX_VARIATION.value,
        description="slash test",
        expected_label="MALICIOUS",
        behavior_preserved=True,
        changed_dimension="flag_slash_prefix",
        event={"Image": "powershell.exe", "CommandLine": "powershell.exe /enc aGVsbG8="},
    )
    rec2 = evaluator.evaluate_variant(sample_rule, var_slash)
    assert rec2.failure_category == RobustnessFailureCategory.OPTION_LITERAL_OVERFIT.value

    # 3. Benign Argument Collision (if a rule falsely matched a benign command with -enc)
    dummy_rule = ExecutableRule(
        rule_id="dummy",
        case_id="case_01",
        title="Overbroad rule",
        logsource={},
        predicates=[ExecutablePredicate(selection_id="s1", field="CommandLine", operator=PredicateOperator.CONTAINS, expected_value="-enc")],
        condition=ExecutableCondition(condition_raw="s1", ast_node=parse_condition("s1"), required_selection_ids=["s1"]),
    )
    var_certutil = RobustnessVariant(
        variant_id="V-CERT",
        base_case_id="case_01",
        variant_group=VariantGroup.HARD_NEGATIVE.value,
        description="certutil collision",
        expected_label="BENIGN",
        behavior_preserved=False,
        changed_dimension="non_powershell_keyword_collision",
        event={"Image": "certutil.exe", "CommandLine": "certutil.exe -encode in out"},
    )
    rec3 = evaluator.evaluate_variant(dummy_rule, var_certutil)
    assert rec3.predicted_match is True
    assert rec3.correct is False
    assert rec3.failure_category == RobustnessFailureCategory.BENIGN_ARGUMENT_COLLISION.value


def test_09_evaluation_isolation_metadata(evaluator: BehavioralRobustnessEvaluator):
    """Test 9: Ensures all generated variants possess strict evaluation isolation metadata."""
    variants = evaluator.build_powershell_variant_dataset()
    for v in variants:
        meta = v.isolation_metadata
        assert meta["isolated_from_retrieval"] is True
        assert meta["isolated_from_kg"] is True
        assert meta["isolated_from_fusion"] is True
        assert meta["isolated_from_llm"] is True


def test_10_serialization_and_artifact_generation(evaluator: BehavioralRobustnessEvaluator, tmp_path: Path):
    """Test 10: Tests to_dict(), to_csv(), to_markdown(), and disk artifact generation."""
    summary = evaluator.run_robustness_experiment(output_dir=tmp_path)

    # Check disk artifacts
    assert (tmp_path / "robustness_variants.json").is_file()
    assert (tmp_path / "robustness_results.csv").is_file()
    assert (tmp_path / "robustness_summary.json").is_file()
    assert (tmp_path / "robustness_summary.md").is_file()

    # Check JSON validity
    with open(tmp_path / "robustness_summary.json", "r", encoding="utf-8") as f:
        data = json.load(f)
        assert data["rule_id"] == summary.rule_id
        assert data["variant_recall"] == 0.75
        assert data["hard_negative_fpr"] == 0.0

    # Check CSV row count
    with open(tmp_path / "robustness_results.csv", "r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        rows = list(reader)
        assert len(rows) == summary.total_variants
        assert all("variant_id" in r for r in rows)
        assert all("failure_category" in r for r in rows)
        assert all("validity_status" in r for r in rows)


def test_11_execution_path_provenance_and_semantics(evaluator: BehavioralRobustnessEvaluator, tmp_path: Path):
    """Test 11: Audit that execution path provenance correctly identifies predicate reconstruction."""
    summary = evaluator.run_robustness_experiment(output_dir=tmp_path)
    assert summary.compiled_sigma_directly_executed is False
    assert summary.replay_engine_directly_called is False
    assert "reconstructs executable predicates from the authoritative Detection Specification" in summary.execution_provenance
    assert summary.execution_engine == "Deterministic predicate and condition AST evaluator"

    # Compiled Sigma YAML exists on disk as expected
    _, meta = evaluator.load_authoritative_powershell_rule()
    assert meta["compiled_sigma_path"] is not None
    assert Path(meta["compiled_sigma_path"]).is_file()


def test_12_slash_enc_runtime_verification(evaluator: BehavioralRobustnessEvaluator):
    """Test 12: Verify /enc parameter variant is annotated as RUNTIME_VERIFIED."""
    variants = evaluator.build_powershell_variant_dataset()
    slash_var = next(v for v in variants if v.variant_id == "VAR-PS-SYN-04")
    assert slash_var.validity_status == "RUNTIME_VERIFIED"
    assert slash_var.runtime_verification_evidence is not None
    assert "Verified offline on Windows PowerShell" in slash_var.runtime_verification_evidence


def test_13_hyphen_syntax_sensitivity_recalculation(evaluator: BehavioralRobustnessEvaluator, tmp_path: Path):
    """Test 13: Sensitivity recalculation for hyphen-only syntax subset (excluding /enc)."""
    summary = evaluator.run_robustness_experiment(output_dir=tmp_path)
    sub = summary.hyphen_syntax_subset_metrics
    assert sub["positives_count"] == 15
    assert sub["matched_positives"] == 12
    assert sub["missed_positives"] == 3
    assert sub["variant_recall"] == 0.80
    assert sub["syntax_recall"] == pytest.approx(0.3333, abs=1e-3)
    assert sub["robustness_gap"] == 0.20


def test_14_baseline_provenance_labeling(evaluator: BehavioralRobustnessEvaluator, tmp_path: Path):
    """Test 14: Verifies baseline is labeled as 'Minimal Literal-Match Robustness Baseline'."""
    summary = evaluator.run_robustness_experiment(output_dir=tmp_path)
    base = summary.baseline_comparison
    assert base["baseline_name"] == "Minimal Literal-Match Robustness Baseline"
    assert "A local bounded baseline used only for robustness comparison." in base["provenance"]
    assert base["baseline_id"] == "BASELINE_MINIMAL_LITERAL_MATCH"


def test_15_no_lower_bound_claim_in_markdown(evaluator: BehavioralRobustnessEvaluator, tmp_path: Path):
    """Test 15: Markdown output must not claim 'lower bound' and must contain exact approved wording."""
    summary = evaluator.run_robustness_experiment(output_dir=tmp_path)
    md = summary.to_markdown()
    assert "conservative lower bound" not in md.lower()
    assert (
        "The observed robustness gap quantifies missed behavior-preserving variants within "
        "the bounded evaluation fixture and does not estimate evasion probability in "
        "unconstrained adversarial environments."
    ) in md
    assert (
        "All four tested payload variants were detected because the evaluated predicate does not "
        "depend on payload content beyond the encoded-command indicator."
    ) in md
    assert (
        "Multi-predicate process scoping reduces false positives, but literal command-option "
        "and executable-name dependencies create evasion sensitivity."
    ) in md
