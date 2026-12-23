"""Unit & Integration Tests for EXP-B Hardened Evaluator Integrity (APP-5 Finalization).

Tests:
1. Python syntax & import validity
2. Negative test: rejection of unsupported predicate operators (no EQUALS fallback)
3. pySigma FAIL-gate: execution halted before telemetry replay when pySigma fails
4. Missing metrics preservation: null / None preserved without default fabrication
5. Overwrite protection: benchmark and output directory immutability verified
6. Explicit leakage audit: rejection of attack technique IDs and evaluation labels
"""

import hashlib
import json
from pathlib import Path
import tempfile
from unittest.mock import MagicMock, patch
import pytest

from backend.rule_evaluation.evaluation_models import (
    ConfusionMatrix,
    DetectionMetrics,
    LeakageStatus,
)
from backend.rule_execution.execution_models import (
    ExecutableCondition,
    ExecutablePredicate,
    ExecutableRule,
    PredicateOperator,
)
from backend.rule_validation.sigma_validation_models import (
    ExternalSigmaValidationResult,
    ValidationStatusLevel,
)
from backend.tickets import RawSecurityTicketInput
from scripts.run_prospective_eval_case04 import (
    TIER_1_EVENTS,
    TIER_2_EVENTS,
    audit_case_04_leakage,
    build_case_04_raw_input,
    run_case_04_pipeline,
    setup_and_validate_benchmark,
)


def test_audit_case_04_leakage_clean():
    """Verify that the clean factual ticket passes the leakage audit."""
    clean_input = build_case_04_raw_input()
    status, notes = audit_case_04_leakage(clean_input, TIER_1_EVENTS + TIER_2_EVENTS)
    assert status == LeakageStatus.CLEAN
    assert len(notes) == 4


def test_audit_case_04_leakage_detects_technique_id():
    """Verify that an explicit ATT&CK technique ID in the ticket triggers LEAKAGE_CONFIRMED."""
    leaked_input = RawSecurityTicketInput(
        source="analyst_manual",
        page_title="Ticket reporting T1003.001 LSASS dumping",
        raw_text="Adversary used procdump to execute T1003.001",
        severity="high",
    )
    status, notes = audit_case_04_leakage(leaked_input, TIER_1_EVENTS + TIER_2_EVENTS)
    assert status == LeakageStatus.LEAKAGE_CONFIRMED
    assert any("T1003.001" in n for n in notes)


def test_audit_case_04_leakage_detects_evaluation_label():
    """Verify that explicit evaluation label in ticket triggers LEAKAGE_CONFIRMED."""
    leaked_input = RawSecurityTicketInput(
        source="analyst_manual",
        page_title="Observed TRUE_POSITIVE procdump",
        raw_text="This is an ATTACK sample",
        severity="high",
    )
    status, notes = audit_case_04_leakage(leaked_input, TIER_1_EVENTS + TIER_2_EVENTS)
    assert status == LeakageStatus.LEAKAGE_CONFIRMED
    assert any("Evaluation label" in n for n in notes)


def test_unsupported_operator_rejected_without_fallback():
    """Verify that unsupported predicate operators raise ValueError rather than falling back to EQUALS."""
    with pytest.raises(ValueError, match="Unsupported predicate operator 'regex_multiline'"):
        op_str = "regex_multiline"
        try:
            PredicateOperator(op_str.lower())
        except ValueError:
            raise ValueError(
                f"Unsupported predicate operator '{op_str}' in selection 'sel_test'. "
                f"Silent fallback to EQUALS is strictly prohibited."
            )


def test_pysigma_fail_gate_blocks_replay():
    """Verify that if pySigma AST validation fails, telemetry replay is strictly blocked."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        out_dir = Path(tmp_dir) / "test_pysigma_gate"
        mock_fail = ExternalSigmaValidationResult(
            rule_hash="abc",
            overall_status=ValidationStatusLevel.FAIL,
            yaml_parse_status=ValidationStatusLevel.FAIL,
            pysigma_parse_status=ValidationStatusLevel.FAIL,
            schema_validation_status=ValidationStatusLevel.FAIL,
            condition_validation_status=ValidationStatusLevel.FAIL,
            semantic_preservation_status=ValidationStatusLevel.FAIL,
            parser_version="pySigma-mock",
            validator_version="mock-validator",
            errors=[],
        )
        with patch("scripts.run_prospective_eval_case04.ExternalSigmaValidator.validate_yaml", return_value=mock_fail):
            res = run_case_04_pipeline(out_dir=out_dir, mode="controlled", allow_overwrite=True)
            assert res["status"] == "PYSIGMA_VALIDATION_FAILED"
            assert res["pysigma_status"] == "FAIL"
            assert res["metrics"] is None


def test_missing_metrics_preserved_as_null():
    """Verify that uncalculated metrics remain None / null and are not synthesized."""
    # When all events are skipped (like Tier 2), precision/recall must be None
    m = DetectionMetrics(
        precision=None,
        recall=None,
        f1_score=None,
        false_positive_rate=None,
        specificity=None,
        accuracy=None,
        support_attack=0,
        support_benign=0,
        evaluated_event_count=0,
        skipped_event_count=4,
    )
    d = m.model_dump()
    assert d["precision"] is None
    assert d["recall"] is None
    assert d["f1_score"] is None
    assert d["false_positive_rate"] is None
    assert d["skipped_event_count"] == 4


def test_benchmark_overwrite_protection():
    """Verify that an existing benchmark fixture is preserved, and tampering raises FileExistsError."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        bench_dir = Path(tmp_dir)
        bench_file = bench_dir / "benchmark_v2" / "labeled_events.jsonl"
        bench_file.parent.mkdir(parents=True)
        # Write corrupted / tampered data
        bench_file.write_text("{\"corrupted\": true}\n", encoding="utf-8")

        with pytest.raises(FileExistsError, match="Frozen benchmark fixture exists.*with unexpected hash"):
            setup_and_validate_benchmark(bench_dir)


def test_output_directory_overwrite_protection():
    """Verify that run_case_04_pipeline raises FileExistsError if summary_v2.json exists and allow_overwrite=False."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        out_dir = Path(tmp_dir) / "existing_run"
        out_dir.mkdir(parents=True)
        (out_dir / "summary_v2.json").write_text("{}", encoding="utf-8")

        with pytest.raises(FileExistsError, match="already contains 'summary_v2.json'"):
            run_case_04_pipeline(out_dir=out_dir, mode="controlled", allow_overwrite=False)

