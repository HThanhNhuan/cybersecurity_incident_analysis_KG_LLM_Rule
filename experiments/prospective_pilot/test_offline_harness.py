"""Offline Harness Verification Test Suite for Prospective Pilot (WP7).

Tests:
1. Staging database isolation (rejects execution if pointing to authoritative data/app.db).
2. Live execution authorization guard (rejects live execution unless explicitly confirmed).
3. Hard call budget enforcement (stops execution when call budget exhausted).
4. Disabled automatic retries and repairs in provider configuration.
5. Missing ground-truth handling under Phase 5 Ground-Truth Gate (strictly None, not 0.0).
6. KG exposure diagnostics (extracts discovered vs context-included evidence).
7. Offline dry-run artifact generation and schema validation.
"""

from __future__ import annotations

import os
import shutil
import tempfile
from pathlib import Path
import pytest

from experiments.prospective_pilot.runner import (
    AuthoritativeDatabaseViolationError,
    CallBudgetExhaustedError,
    LiveExecutionUnauthorizedError,
    ProspectivePilotRunner,
)
from experiments.prospective_pilot.schema import TrialArtifactSchema, ExperimentManifest

REPO_ROOT = Path(__file__).resolve().parent.parent.parent


def test_authoritative_database_isolation():
    """Harness must fail closed if the staging database path equals authoritative data/app.db."""
    canonical_db = REPO_ROOT / "data" / "app.db"
    with pytest.raises(AuthoritativeDatabaseViolationError) as exc_info:
        ProspectivePilotRunner(
            experiment_id="EXP-PROSP-01",
            dry_run=True,
            staging_db_path=canonical_db,
        )
    assert "FATAL ISOLATION VIOLATION" in str(exc_info.value)


def test_live_execution_authorization_guard():
    """Harness must fail closed if live execution is enabled without explicit confirmation flag."""
    with pytest.raises(LiveExecutionUnauthorizedError) as exc_info:
        ProspectivePilotRunner(
            experiment_id="EXP-PROSP-01",
            dry_run=False,
            live_execution=True,
            authorization_confirmed=False,
        )
    assert "FATAL AUTHORIZATION VIOLATION" in str(exc_info.value)


def test_dry_run_execution_and_schema_validation():
    """Harness in dry-run mode must execute offline without external LLM calls and produce valid artifacts."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        staging_db = tmp_path / "test_staging.db"
        output_dir = tmp_path / "outputs"

        runner = ProspectivePilotRunner(
            experiment_id="EXP-PROSP-01",
            dry_run=True,
            live_execution=False,
            call_budget=3,
            staging_db_path=staging_db,
            output_dir=output_dir,
        )
        try:
            manifest = runner.execute_all()
            assert manifest.status == "COMPLETED"
            assert manifest.execution_mode == "DRY_RUN"
            assert manifest.total_calls_consumed == 0
            assert len(manifest.trials) == 3

            for trial in manifest.trials:
                # Schema compliance
                assert isinstance(trial, TrialArtifactSchema)
                assert trial.api_outcome == "DRY_RUN"
                assert trial.request_count == 0
                assert trial.prompt_fingerprint is not None
                assert trial.context_fingerprint is not None
                # Zero retries and repairs
                assert trial.provider_config.get("max_retries") == 0
                assert trial.provider_config.get("max_repairs") == 0
                # Null metrics under Phase 5 Ground-Truth Gate (never 0.0)
                assert trial.metrics is None
                assert trial.confusion_matrix is None
                assert trial.evaluation_status == "DETECTION_EFFECTIVENESS_NOT_EVALUATED"
                assert trial.recorded_confidence is None
        finally:
            runner.close()
            import gc
            gc.collect()


def test_call_budget_enforcement():
    """Harness must enforce the call budget limit."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        staging_db = tmp_path / "test_staging.db"
        output_dir = tmp_path / "outputs"

        runner = ProspectivePilotRunner(
            experiment_id="EXP-PROSP-01",
            dry_run=False,
            live_execution=True,
            authorization_confirmed=True,
            call_budget=0,  # 0 budget forces immediate exhaustion
            staging_db_path=staging_db,
            output_dir=output_dir,
        )
        try:
            manifest = runner.execute_all()
            assert manifest.status == "HARD_STOPPED"
            assert "Maximum call budget exhausted" in (manifest.stopping_reason or "")
            assert manifest.total_calls_consumed == 0
        finally:
            runner.close()
            import gc
            gc.collect()


def test_ground_truth_gate_preservation():
    """Ground-Truth Gate must never fabricate metrics for unlabelled cases."""
    trial = TrialArtifactSchema(
        experiment_id="EXP-PROSP-02",
        trial_id="EXP-PROSP-02-T01-TEST",
        case_id="EXP-PROSP-02-CASE-04",
        arm="KG_ASSISTED",
        repetition_index=1,
        execution_order=1,
        api_outcome="DRY_RUN",
        kg_exposure={
            "arm": "KG_ASSISTED",
            "kg_mode": "EXECUTED",
            "kg_contributed_to_fusion": True,
            "kg_candidate_count": 5,
            "kg_path_count": 2,
            "kg_edge_count": 4,
            "discovered_evidence_ids": ["EV-01"],
            "fusion_selected_evidence_ids": ["EV-01"],
            "context_included_evidence_ids": ["EV-01"],
            "injected_kg_triples_count": 0,
            "prompt_injected_evidence_ids": [],
            "cited_evidence_ids": None,
        },
    )
    # Validate that default evaluation status is preserved and metrics remain None
    assert trial.evaluation_status == "DETECTION_EFFECTIVENESS_NOT_EVALUATED"
    assert trial.metrics is None
    assert trial.confusion_matrix is None
    assert trial.recorded_confidence is None
