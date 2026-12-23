"""Tests for authoritative frozen case seed loader and provenance verification."""

import hashlib
from pathlib import Path

import pytest
import yaml

from backend.application.seed import AUTHORITATIVE_CASES, AuthoritativeSeedLoader
from backend.persistence import (
    DetectionSpecificationRecord,
    EvaluationRunRecord,
    EvidenceSnapshotRecord,
    GenerationRunRecord,
    GenerationStepRecord,
    ReplayRunRecord,
    SecurityTicketRecord,
    SigmaRuleRecord,
    TranslationRunRecord,
    ValidationRunRecord,
    get_engine,
    get_session_factory,
    init_db,
)


@pytest.fixture
def test_db_session(tmp_path: Path):
    """Provide an isolated, file-backed temporary SQLite database session."""
    db_file = tmp_path / "test_seed.db"
    engine = get_engine(f"sqlite:///{db_file.as_posix()}")
    init_db(engine)
    factory = get_session_factory(engine)
    session = factory()
    try:
        yield session
    finally:
        session.close()


def test_seed_loader_imports_all_3_authoritative_cases(test_db_session):
    """Verify that exactly 3 cases are imported with all relational artifacts."""
    loader = AuthoritativeSeedLoader(test_db_session)
    res = loader.seed_all()

    # Factual created counts on first run
    assert res["created"]["tickets"] == 3
    assert res["created"]["generation_runs"] == 3
    assert res["created"]["evidence_snapshots"] == 3
    assert res["created"]["detection_specifications"] == 3
    assert res["created"]["rules"] == 3
    assert res["created"]["validation_runs"] == 3
    assert res["created"]["translation_runs"] == 3
    assert res["created"]["replay_runs"] == 3
    assert res["created"]["evaluation_runs"] == 3
    assert res["failed"] == 0

    tickets = test_db_session.query(SecurityTicketRecord).all()
    assert len(tickets) == 3
    ticket_ids = {t.ticket_id for t in tickets}
    assert ticket_ids == {"TICKET-LLM-001", "TICKET-ST2-002", "TICKET-DS-003"}


def test_seed_loader_idempotency_double_run(test_db_session):
    """Verify running seed_all() twice produces zero duplicate rows and reports created=0 on second run."""
    loader = AuthoritativeSeedLoader(test_db_session)
    first_res = loader.seed_all()
    second_res = loader.seed_all()

    # First run created 3 of each
    assert first_res["created"]["tickets"] == 3
    assert first_res["existing"]["tickets"] == 0

    # Second run created 0 of each and reported existing=3
    assert second_res["created"]["tickets"] == 0
    assert second_res["created"]["generation_runs"] == 0
    assert second_res["created"]["evidence_snapshots"] == 0
    assert second_res["created"]["detection_specifications"] == 0
    assert second_res["created"]["rules"] == 0
    assert second_res["created"]["validation_runs"] == 0
    assert second_res["created"]["translation_runs"] == 0
    assert second_res["created"]["replay_runs"] == 0
    assert second_res["created"]["evaluation_runs"] == 0

    assert second_res["existing"]["tickets"] == 3
    assert second_res["existing"]["generation_runs"] == 3
    assert second_res["existing"]["rules"] == 3
    assert second_res["failed"] == 0

    # Assert database row counts remain exactly 3 for all primary entities
    assert test_db_session.query(SecurityTicketRecord).count() == 3
    assert test_db_session.query(GenerationRunRecord).count() == 3
    assert test_db_session.query(DetectionSpecificationRecord).count() == 3
    assert test_db_session.query(SigmaRuleRecord).count() == 3
    assert test_db_session.query(ValidationRunRecord).count() == 3
    assert test_db_session.query(TranslationRunRecord).count() == 3
    assert test_db_session.query(ReplayRunRecord).count() == 3
    assert test_db_session.query(EvaluationRunRecord).count() == 3
    # 12 steps per run * 3 runs = 36 steps
    assert test_db_session.query(GenerationStepRecord).count() == 36


def test_seed_provenance_actual_sha256_verification(test_db_session):
    """Verify stored SHA-256 hashes match actual file bytes on disk."""
    loader = AuthoritativeSeedLoader(test_db_session)
    loader.seed_all()

    repo_root = Path(__file__).resolve().parent.parent

    for case_cfg in AUTHORITATIVE_CASES:
        case_id = case_cfg["case_id"]
        logical_id = case_cfg["logical_rule_id"]

        rule = (
            test_db_session.query(SigmaRuleRecord)
            .filter(SigmaRuleRecord.logical_rule_id == logical_id)
            .first()
        )
        assert rule is not None

        # Verify rule YAML SHA-256 against actual file
        disk_yaml_path = (
            repo_root / "outputs" / "rule_generation" / "examples" / case_id / "sigma_rule.yml"
        )
        assert disk_yaml_path.is_file()
        expected_sha = hashlib.sha256(disk_yaml_path.read_bytes()).hexdigest()
        assert rule.artifact_sha256 == expected_sha


def test_seed_evidence_snapshot_real_artifact_types(test_db_session):
    """Verify detection_specification.json is NOT used as fake retrieval or fusion artifact."""
    loader = AuthoritativeSeedLoader(test_db_session)
    loader.seed_all()

    snapshots = test_db_session.query(EvidenceSnapshotRecord).all()
    assert len(snapshots) == 3
    for s in snapshots:
        # Since retrieval and fusion artifacts were not persisted historically as standalone files,
        # their paths and hashes must be null, never substituting detection_specification.json
        assert s.retrieval_artifact_path is None
        assert s.retrieval_sha256 is None
        assert s.kg_artifact_path is None
        assert s.kg_sha256 is None
        assert s.fusion_artifact_path is None
        assert s.fusion_sha256 is None
        assert s.summary_json.get("retrieval_artifact_status") == "NOT_AVAILABLE"
        assert s.summary_json.get("fusion_artifact_status") == "NOT_AVAILABLE"


def test_seed_generation_runs_record_frozen_demo_mode_and_checkpoint(test_db_session):
    """Verify generation runs record mode=FROZEN_DEMO and research_checkpoint=f38dd00."""
    loader = AuthoritativeSeedLoader(test_db_session)
    loader.seed_all()

    runs = test_db_session.query(GenerationRunRecord).all()
    for r in runs:
        assert r.mode == "FROZEN_DEMO"
        assert r.research_checkpoint == "f38dd00"
        assert r.status == "COMPLETED"
        assert r.current_stage == "RULE_READY"


def test_seed_steps_have_12_ordered_stages_with_authentic_provenance(test_db_session):
    """Verify historical generation steps distinguish imported frozen stages from unpersisted stages."""
    loader = AuthoritativeSeedLoader(test_db_session)
    loader.seed_all()

    expected_stages = [
        ("CREATED", "IMPORTED_FROZEN", "SUCCESS"),
        ("TICKET_INGESTED", "NOT_AVAILABLE", "NOT_AVAILABLE"),
        ("ENRICHMENT_COMPLETED", "NOT_AVAILABLE", "NOT_AVAILABLE"),
        ("RETRIEVAL_COMPLETED", "NOT_AVAILABLE", "NOT_AVAILABLE"),
        ("KG_COMPLETED", "NOT_AVAILABLE", "NOT_AVAILABLE"),
        ("FUSION_COMPLETED", "NOT_AVAILABLE", "NOT_AVAILABLE"),
        ("CONTEXT_BUILT", "NOT_AVAILABLE", "NOT_AVAILABLE"),
        ("DRAFT_GENERATED", "NOT_AVAILABLE", "NOT_AVAILABLE"),
        ("SPEC_VERIFIED", "IMPORTED_FROZEN", "SUCCESS"),
        ("RULE_COMPILED", "IMPORTED_FROZEN", "SUCCESS"),
        ("RULE_VALIDATED", "IMPORTED_FROZEN", "SUCCESS"),
        ("RULE_READY", "IMPORTED_FROZEN", "SUCCESS"),
    ]

    runs = test_db_session.query(GenerationRunRecord).all()
    for r in runs:
        steps = (
            test_db_session.query(GenerationStepRecord)
            .filter(GenerationStepRecord.generation_run_id == r.id)
            .order_by(GenerationStepRecord.step_order.asc())
            .all()
        )
        assert len(steps) == 12
        for s, (exp_name, exp_mode, exp_status) in zip(steps, expected_stages):
            assert s.stage_name == exp_name
            assert s.execution_mode == exp_mode
            assert s.status == exp_status
            # Historical frozen stages must never have artificial durations (duration_ms is None)
            assert s.duration_ms is None
            if s.stage_name == "RULE_READY":
                assert s.source_artifact_path.endswith("external_validation.json")
                assert not s.source_artifact_path.endswith("splunk_translation.json")
                assert s.step_metadata.get("note") == "Rule readiness verified by external Sigma conformance validation"


def test_seed_case_01_metrics_and_replay_fidelity(test_db_session):
    """Verify Case 01 replay is NO_MATCH and evaluation matches 1.0 F1 benchmark."""
    loader = AuthoritativeSeedLoader(test_db_session)
    loader.seed_all()

    rule_case1 = (
        test_db_session.query(SigmaRuleRecord)
        .filter(SigmaRuleRecord.logical_rule_id == "LR-WIN-PS-001")
        .first()
    )
    assert rule_case1 is not None

    replay = (
        test_db_session.query(ReplayRunRecord)
        .filter(ReplayRunRecord.rule_id == rule_case1.id)
        .first()
    )
    assert replay is not None
    assert replay.replay_status == "NO_MATCH"
    assert replay.match_count == 0
    assert replay.execution_error_count == 0

    evaluation = (
        test_db_session.query(EvaluationRunRecord)
        .filter(EvaluationRunRecord.rule_id == rule_case1.id)
        .first()
    )
    assert evaluation is not None
    assert evaluation.f1_score == 1.0
    assert evaluation.tp == 3
    assert evaluation.fp == 0


def test_seed_case_02_replay_pass_and_alert_capture(test_db_session):
    """Verify Case 02 replay captures 17 alerts with status PASS."""
    loader = AuthoritativeSeedLoader(test_db_session)
    loader.seed_all()

    rule_case2 = (
        test_db_session.query(SigmaRuleRecord)
        .filter(SigmaRuleRecord.logical_rule_id == "LR-WIN-SCHTASKS-002")
        .first()
    )
    assert rule_case2 is not None

    replay = (
        test_db_session.query(ReplayRunRecord)
        .filter(ReplayRunRecord.rule_id == rule_case2.id)
        .first()
    )
    assert replay is not None
    assert replay.replay_status == "PASS"
    assert replay.match_count == 17
    assert replay.execution_error_count == 0
    # Alerts must be labeled UNKNOWN in raw alerts
    assert len(replay.raw_matches) == 17
    for m in replay.raw_matches:
        assert m.get("alert_classification") == "UNKNOWN"


def test_seed_case_03_controlled_evaluation_available_despite_missing_replay_telemetry(test_db_session):
    """Verify Case 03 evaluation is AVAILABLE with formal metrics despite replay TOOL_ERROR."""
    loader = AuthoritativeSeedLoader(test_db_session)
    loader.seed_all()

    rule_case3 = (
        test_db_session.query(SigmaRuleRecord)
        .filter(SigmaRuleRecord.logical_rule_id == "LR-NET-C2-003")
        .first()
    )
    assert rule_case3 is not None

    # Replay is TOOL_ERROR due to missing empirical DeviceNetworkEvents telemetry
    replay = (
        test_db_session.query(ReplayRunRecord)
        .filter(ReplayRunRecord.rule_id == rule_case3.id)
        .first()
    )
    assert replay is not None
    assert replay.replay_status == "TOOL_ERROR"

    # Evaluation is AVAILABLE with formal controlled procedure-derived benchmark metrics
    evaluation = (
        test_db_session.query(EvaluationRunRecord)
        .filter(EvaluationRunRecord.rule_id == rule_case3.id)
        .first()
    )
    assert evaluation is not None
    assert evaluation.ground_truth_status == "AVAILABLE"
    assert evaluation.benchmark_type == "CONTROLLED_PROCEDURE_DERIVED"
    assert evaluation.evaluation_status == "PARTIALLY_EVALUATED"
    assert evaluation.leakage_status == "UNRESOLVED"
    assert evaluation.tp == 2
    assert evaluation.fp == 0
    assert evaluation.tn == 2
    assert evaluation.fn == 0
    assert evaluation.precision == 1.0
    assert evaluation.recall == 1.0
    assert evaluation.f1_score == 1.0
    assert evaluation.false_positive_rate == 0.0


def test_seed_manifest_and_yaml_integrity(test_db_session):
    """Verify compilation manifest and Sigma YAML parse properly for all seeded rules."""
    loader = AuthoritativeSeedLoader(test_db_session)
    loader.seed_all()

    rules = test_db_session.query(SigmaRuleRecord).all()
    for r in rules:
        parsed = yaml.safe_load(r.sigma_yaml)
        assert isinstance(parsed, dict)
        assert "title" in parsed
        assert "detection" in parsed
        assert "condition" in parsed["detection"]
        assert isinstance(r.manifest, dict)
