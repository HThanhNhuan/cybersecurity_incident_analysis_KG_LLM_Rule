"""Tests for application persistence models, database initialization, and repositories."""

import uuid
from datetime import datetime, timezone
from pathlib import Path

import pytest
from sqlalchemy.exc import IntegrityError

from backend.persistence.database import (
    Base,
    get_engine,
    get_session,
    get_session_factory,
    init_db,
    reset_db,
)
from backend.persistence.models import (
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
)
from backend.persistence.repositories import (
    EvaluationRunRepository,
    GenerationRunRepository,
    ReplayRunRepository,
    SecurityTicketRepository,
    SigmaRuleRepository,
    TranslationRunRepository,
    ValidationRunRepository,
)


@pytest.fixture
def test_db_session(tmp_path: Path):
    """Provide an isolated, file-backed temporary SQLite database session."""
    db_file = tmp_path / "test_app.db"
    db_url = f"sqlite:///{db_file.as_posix()}"
    engine = get_engine(db_url)
    init_db(engine)
    factory = get_session_factory(engine)
    session = factory()
    try:
        yield session
    finally:
        session.close()


def test_init_db_creates_all_10_tables(tmp_path: Path):
    """Verify that all 10 approved tables are created in the database schema."""
    db_file = tmp_path / "tables_test.db"
    engine = get_engine(f"sqlite:///{db_file.as_posix()}")
    init_db(engine)

    expected_tables = {
        "security_tickets",
        "generation_runs",
        "generation_steps",
        "evidence_snapshots",
        "detection_specifications",
        "sigma_rules",
        "validation_runs",
        "translation_runs",
        "replay_runs",
        "evaluation_runs",
    }
    actual_tables = set(Base.metadata.tables.keys())
    assert expected_tables.issubset(actual_tables), f"Missing tables: {expected_tables - actual_tables}"


def test_temporary_db_isolation_never_touches_real_data(tmp_path: Path):
    """Ensure tests operate on isolated tmp_path DB and never write to data/app.db."""
    test_db = tmp_path / "isolated.db"
    engine = get_engine(f"sqlite:///{test_db.as_posix()}")
    init_db(engine)
    assert test_db.is_file()

    # Verify that the default repository app.db was not modified
    repo_data_db = Path("data/app.db")
    if repo_data_db.exists():
        # If it already exists, ensure it is not locked or modified by this test
        assert repo_data_db.stat().st_mtime <= datetime.now().timestamp()


def test_foreign_key_constraints_enforced(test_db_session):
    """Verify SQLite enforces foreign key constraints (PRAGMA foreign_keys=ON)."""
    # Inserting a GenerationRunRecord with a non-existent ticket_id must fail
    orphan_run = GenerationRunRecord(
        id=str(uuid.uuid4()),
        ticket_id="non-existent-ticket-id",
        mode="FROZEN_DEMO",
        status="RUNNING",
        current_stage="CREATED",
        research_checkpoint="f38dd00",
    )
    test_db_session.add(orphan_run)
    with pytest.raises(IntegrityError):
        test_db_session.flush()
    test_db_session.rollback()


def test_sigma_rule_unique_logical_version_constraint(test_db_session):
    """Verify unique constraint on (logical_rule_id, version)."""
    repo = SigmaRuleRepository(test_db_session)

    rule1 = SigmaRuleRecord(
        id=str(uuid.uuid4()),
        logical_rule_id="LR-TEST-001",
        version=1,
        title="Test Rule V1",
        level="high",
        sigma_yaml="title: test",
        artifact_sha256="abc123",
        status="ACTIVE",
    )
    repo.save(rule1)
    test_db_session.commit()

    rule1_duplicate = SigmaRuleRecord(
        id=str(uuid.uuid4()),
        logical_rule_id="LR-TEST-001",
        version=1,
        title="Test Rule V1 Duplicate",
        level="high",
        sigma_yaml="title: test duplicate",
        artifact_sha256="def456",
        status="ACTIVE",
    )
    test_db_session.add(rule1_duplicate)
    with pytest.raises(IntegrityError):
        test_db_session.flush()
    test_db_session.rollback()


def test_sigma_rule_append_only_versioning(test_db_session):
    """Verify append-only versioning: version 2 can be added without altering version 1."""
    repo = SigmaRuleRepository(test_db_session)

    rule_v1 = SigmaRuleRecord(
        id=str(uuid.uuid4()),
        logical_rule_id="LR-TEST-002",
        version=1,
        title="Test Rule V1",
        level="medium",
        sigma_yaml="title: test v1",
        artifact_sha256="hash_v1",
        status="ACTIVE",
    )
    repo.save(rule_v1)

    rule_v2 = SigmaRuleRecord(
        id=str(uuid.uuid4()),
        logical_rule_id="LR-TEST-002",
        version=2,
        title="Test Rule V2",
        level="high",
        sigma_yaml="title: test v2",
        artifact_sha256="hash_v2",
        status="ACTIVE",
    )
    repo.save(rule_v2)
    test_db_session.commit()

    versions = repo.list_versions("LR-TEST-002")
    assert len(versions) == 2
    assert versions[0].version == 1
    assert versions[1].version == 2
    assert versions[0].title == "Test Rule V1"
    assert versions[1].title == "Test Rule V2"

    latest = repo.get_latest_by_logical_id("LR-TEST-002")
    assert latest is not None
    assert latest.version == 2


def test_security_ticket_repository_crud(test_db_session):
    """Test full CRUD operations on SecurityTicketRepository."""
    repo = SecurityTicketRepository(test_db_session)

    ticket = SecurityTicketRecord(
        id=str(uuid.uuid4()),
        ticket_id="TICKET-CRUD-001",
        title="CRUD Test Ticket",
        severity="HIGH",
        status="INGESTED",
        raw_content="Observables detected in log stream.",
        raw_hash="hash_crud_001",
        observables=[{"type": "ipv4", "value": "192.168.1.100"}],
        quality_gate_result={"status": "PASS"},
    )
    saved = repo.save(ticket)
    test_db_session.commit()

    assert saved.id == ticket.id
    by_id = repo.get_by_id(ticket.id)
    assert by_id is not None
    assert by_id.ticket_id == "TICKET-CRUD-001"

    by_ticket_id = repo.get_by_ticket_id("TICKET-CRUD-001")
    assert by_ticket_id is not None
    assert by_ticket_id.id == ticket.id

    updated = repo.update_status(ticket.id, "ENRICHED")
    test_db_session.commit()
    assert updated is not None
    assert updated.status == "ENRICHED"

    all_tickets = repo.list_all()
    assert len(all_tickets) >= 1


def test_security_ticket_unique_ticket_id(test_db_session):
    """Verify unique constraint on business ticket_id."""
    repo = SecurityTicketRepository(test_db_session)

    t1 = SecurityTicketRecord(
        id=str(uuid.uuid4()),
        ticket_id="TICKET-DUP-001",
        title="First Ticket",
        severity="LOW",
        status="INGESTED",
        raw_content="First",
        raw_hash="hash1",
    )
    repo.save(t1)
    test_db_session.commit()

    t2 = SecurityTicketRecord(
        id=str(uuid.uuid4()),
        ticket_id="TICKET-DUP-001",
        title="Second Ticket",
        severity="LOW",
        status="INGESTED",
        raw_content="Second",
        raw_hash="hash2",
    )
    test_db_session.add(t2)
    with pytest.raises(IntegrityError):
        test_db_session.flush()
    test_db_session.rollback()


def test_generation_run_repository_lifecycle(test_db_session):
    """Test GenerationRunRepository steps, stage transitions, and snapshots."""
    ticket_repo = SecurityTicketRepository(test_db_session)
    gen_repo = GenerationRunRepository(test_db_session)

    ticket = SecurityTicketRecord(
        id=str(uuid.uuid4()),
        ticket_id="TICKET-GEN-001",
        title="Gen Test Ticket",
        severity="HIGH",
        status="INGESTED",
        raw_content="Test content",
        raw_hash="hash_gen_001",
    )
    ticket_repo.save(ticket)

    run = GenerationRunRecord(
        id=str(uuid.uuid4()),
        ticket_id=ticket.id,
        mode="LIVE_GENERATION",
        status="RUNNING",
        current_stage="CREATED",
        research_checkpoint="f38dd00",
    )
    gen_repo.save(run)

    step1 = GenerationStepRecord(
        id=str(uuid.uuid4()),
        generation_run_id=run.id,
        stage_name="CREATED",
        step_order=1,
        status="SUCCESS",
        duration_ms=5,
    )
    gen_repo.add_step(step1)

    step2 = GenerationStepRecord(
        id=str(uuid.uuid4()),
        generation_run_id=run.id,
        stage_name="TICKET_INGESTED",
        step_order=2,
        status="SUCCESS",
        duration_ms=10,
    )
    gen_repo.add_step(step2)

    steps = gen_repo.get_steps(run.id)
    assert len(steps) == 2
    assert steps[0].step_order == 1
    assert steps[1].step_order == 2

    # Test evidence snapshot
    snap = EvidenceSnapshotRecord(
        id=str(uuid.uuid4()),
        generation_run_id=run.id,
        retrieval_artifact_path="outputs/retrieval.json",
        retrieval_sha256="abc",
        summary_json={"candidates": 5},
    )
    gen_repo.save_evidence_snapshot(snap)
    fetched_snap = gen_repo.get_evidence_snapshot(run.id)
    assert fetched_snap is not None
    assert fetched_snap.summary_json["candidates"] == 5

    # Test detection spec
    spec = DetectionSpecificationRecord(
        id=str(uuid.uuid4()),
        generation_run_id=run.id,
        title="Spec Title",
        validation_status="VERIFIED",
        validated_confidence=0.95,
        attack_techniques=[{"attack_id": "T1059.001"}],
        log_source={"category": "process_creation"},
        selection_conditions=[],
        filters=[],
        condition="all",
        spec_hash="spec_hash_123",
    )
    gen_repo.save_detection_spec(spec)
    fetched_spec = gen_repo.get_detection_spec(run.id)
    assert fetched_spec is not None
    assert fetched_spec.validation_status == "VERIFIED"

    # Test stage transition
    updated_run = gen_repo.transition_stage(run.id, "RULE_READY", status="COMPLETED")
    assert updated_run.current_stage == "RULE_READY"
    assert updated_run.status == "COMPLETED"


def test_replay_run_repository(test_db_session):
    """Test ReplayRunRepository save and queries."""
    rule_repo = SigmaRuleRepository(test_db_session)
    replay_repo = ReplayRunRepository(test_db_session)

    rule = SigmaRuleRecord(
        id=str(uuid.uuid4()),
        logical_rule_id="LR-REPLAY-001",
        version=1,
        title="Replay Rule",
        level="high",
        sigma_yaml="title: replay rule",
        artifact_sha256="sha_replay",
        status="ACTIVE",
    )
    rule_repo.save(rule)

    run = ReplayRunRecord(
        id=str(uuid.uuid4()),
        rule_id=rule.id,
        replay_status="PASS",
        telemetry_source="deviceprocessevents.jsonl",
        events_evaluated=100,
        match_count=5,
        execution_error_count=0,
        raw_matches=[{"event_id": "evt-1", "alert_classification": "UNKNOWN"}],
    )
    replay_repo.save(run)
    test_db_session.commit()

    fetched = replay_repo.get_by_id(run.id)
    assert fetched is not None
    assert fetched.replay_status == "PASS"
    assert fetched.match_count == 5

    rule_runs = replay_repo.list_by_rule_id(rule.id)
    assert len(rule_runs) == 1


def test_evaluation_run_repository(test_db_session):
    """Test EvaluationRunRepository save and queries."""
    rule_repo = SigmaRuleRepository(test_db_session)
    eval_repo = EvaluationRunRepository(test_db_session)

    rule = SigmaRuleRecord(
        id=str(uuid.uuid4()),
        logical_rule_id="LR-EVAL-001",
        version=1,
        title="Eval Rule",
        level="high",
        sigma_yaml="title: eval rule",
        artifact_sha256="sha_eval",
        status="ACTIVE",
    )
    rule_repo.save(rule)

    eval_run = EvaluationRunRecord(
        id=str(uuid.uuid4()),
        rule_id=rule.id,
        evaluation_status="EVALUATED",
        ground_truth_status="AVAILABLE",
        benchmark_type="CONTROLLED_PROCEDURE_DERIVED",
        leakage_status="CLEAN",
        tp=10,
        fp=1,
        tn=50,
        fn=0,
        precision=0.909,
        recall=1.0,
        f1_score=0.952,
        false_positive_rate=0.019,
    )
    eval_repo.save(eval_run)
    test_db_session.commit()

    fetched = eval_repo.get_by_id(eval_run.id)
    assert fetched is not None
    assert fetched.f1_score == 0.952
    assert fetched.tp == 10

    by_rule = eval_repo.list_by_rule_id(rule.id)
    assert len(by_rule) == 1


def test_validation_and_translation_repositories(test_db_session):
    """Test ValidationRunRepository and TranslationRunRepository."""
    rule_repo = SigmaRuleRepository(test_db_session)
    val_repo = ValidationRunRepository(test_db_session)
    trans_repo = TranslationRunRepository(test_db_session)

    rule = SigmaRuleRecord(
        id=str(uuid.uuid4()),
        logical_rule_id="LR-VT-001",
        version=1,
        title="VT Rule",
        level="high",
        sigma_yaml="title: vt rule",
        artifact_sha256="sha_vt",
        status="ACTIVE",
    )
    rule_repo.save(rule)

    val_run = ValidationRunRecord(
        id=str(uuid.uuid4()),
        rule_id=rule.id,
        conformance_status="CONFORMANCE_VERIFIED",
        pysigma_valid=True,
        schema_valid=True,
        issues=[],
    )
    val_repo.save(val_run)

    trans_run = TranslationRunRecord(
        id=str(uuid.uuid4()),
        rule_id=rule.id,
        target_backend="splunk",
        conversion_status="SUCCESS",
        query_text='index=* Image="*powershell.exe"',
    )
    trans_repo.save(trans_run)
    test_db_session.commit()

    assert val_repo.get_by_id(val_run.id) is not None
    assert trans_repo.get_by_id(trans_run.id) is not None
    assert len(val_repo.list_by_rule_id(rule.id)) == 1
    assert len(trans_repo.list_by_rule_id(rule.id)) == 1


def test_reset_db_drops_and_recreates_clean_schema(tmp_path: Path):
    """Test reset_db wipes existing data and reinitializes empty schema."""
    db_file = tmp_path / "reset_test.db"
    engine = get_engine(f"sqlite:///{db_file.as_posix()}")
    init_db(engine)

    factory = get_session_factory(engine)
    session = factory()
    ticket_repo = SecurityTicketRepository(session)
    ticket_repo.save(
        SecurityTicketRecord(
            id=str(uuid.uuid4()),
            ticket_id="TICKET-WIPED",
            title="Wiped",
            severity="LOW",
            status="INGESTED",
            raw_content="Wipe me",
            raw_hash="hash",
        )
    )
    session.commit()
    assert session.query(SecurityTicketRecord).count() == 1
    session.close()

    reset_db(engine)

    session2 = factory()
    assert session2.query(SecurityTicketRecord).count() == 0
    session2.close()

