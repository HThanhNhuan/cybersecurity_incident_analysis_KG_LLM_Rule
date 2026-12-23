"""Pytest fixtures for FastAPI API testing with an isolated SQLite database."""

from __future__ import annotations

from pathlib import Path
from typing import Generator, Tuple

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import Engine, create_engine, event
from sqlalchemy.orm import Session, sessionmaker

from backend.api.dependencies import get_db
from backend.api.main import create_app

REQUIRED_RESEARCH_ARTIFACTS = [
    # Case 01
    "outputs/rule_generation/examples/case_01_powershell_encoded/sigma_rule.yml",
    "outputs/rule_generation/examples/case_01_powershell_encoded/detection_specification.json",
    "outputs/rule_validation/cases/case_01_powershell_encoded/external_validation.json",
    "outputs/rule_execution/cases/case_01_powershell_encoded/replay_summary.json",
    "outputs/rule_evaluation/cases/case_01_powershell_encoded/evaluation.json",
    "outputs/rule_evaluation/evidence_cards/case_01_powershell_encoded.json",
    # Case 02
    "outputs/rule_generation/examples/case_02_scheduled_task/sigma_rule.yml",
    "outputs/rule_generation/examples/case_02_scheduled_task/detection_specification.json",
    "outputs/rule_validation/cases/case_02_scheduled_task/external_validation.json",
    "outputs/rule_execution/cases/case_02_scheduled_task/replay_summary.json",
    "outputs/rule_evaluation/cases/case_02_scheduled_task/evaluation.json",
    "outputs/rule_evaluation/evidence_cards/case_02_scheduled_task.json",
    # Case 03
    "outputs/rule_generation/examples/case_03_c2_network_connection/sigma_rule.yml",
    "outputs/rule_generation/examples/case_03_c2_network_connection/detection_specification.json",
    "outputs/rule_validation/cases/case_03_c2_network_connection/external_validation.json",
    "outputs/rule_execution/cases/case_03_c2_network_connection/replay_summary.json",
    "outputs/rule_evaluation/cases/case_03_c2_network_connection/evaluation.json",
    "outputs/rule_evaluation/evidence_cards/case_03_c2_network_connection.json",
]


@pytest.fixture(scope="session")
def repo_root() -> Path:
    """Return repository root path."""
    return Path(__file__).resolve().parent.parent.parent


@pytest.fixture(scope="session", autouse=True)
def enforce_frozen_research_artifacts(repo_root: Path) -> None:
    """Session-scoped precondition check verifying required frozen research artifacts exist.

    Fails explicitly with a descriptive error if outputs/ or frozen artifacts (f38dd00)
    are missing, enforcing the zero-fabrication policy.
    """
    missing = []
    for rel_path in REQUIRED_RESEARCH_ARTIFACTS:
        full_path = repo_root / rel_path
        if not full_path.is_file():
            missing.append(rel_path)

    if missing:
        missing_str = "\n  - ".join(missing)
        pytest.fail(
            f"Required frozen research baseline (f38dd00) artifacts are missing:\n  - {missing_str}\n"
            "Zero-fabrication policy enforced: API tests require genuine frozen research outputs."
        )


@pytest.fixture
def test_db_setup(tmp_path: Path) -> Generator[Tuple[Engine, sessionmaker[Session]], None, None]:
    """Create an isolated temporary file-based SQLite database engine and session factory."""
    db_path = tmp_path / "test_api.db"
    db_url = f"sqlite:///{db_path.as_posix()}"

    engine = create_engine(
        db_url,
        connect_args={"check_same_thread": False},
    )

    @event.listens_for(engine, "connect")
    def _fk(dbapi_conn, _):
        cursor = dbapi_conn.cursor()
        cursor.execute("PRAGMA foreign_keys=ON;")
        cursor.close()

    session_factory = sessionmaker(bind=engine, class_=Session, expire_on_commit=False)

    yield engine, session_factory
    engine.dispose()


@pytest.fixture
def test_app(test_db_setup: Tuple[Engine, sessionmaker[Session]]) -> FastAPI:
    """Create an isolated FastAPI application instance bound to the temporary SQLite database."""
    engine, session_factory = test_db_setup
    return create_app(
        engine=engine,
        session_factory=session_factory,
        seed_on_startup=True,
    )


@pytest.fixture
def client(
    test_app: FastAPI,
    test_db_setup: Tuple[Engine, sessionmaker[Session]],
) -> Generator[TestClient, None, None]:
    """Provide a TestClient with an isolated database initialized and seeded by lifespan."""
    _, session_factory = test_db_setup

    def _override_get_db() -> Generator[Session, None, None]:
        session = session_factory()
        try:
            yield session
        finally:
            session.close()

    test_app.dependency_overrides[get_db] = _override_get_db
    with TestClient(test_app, raise_server_exceptions=False) as c:
        yield c
    test_app.dependency_overrides.clear()


@pytest.fixture
def test_db_session(
    test_db_setup: Tuple[Engine, sessionmaker[Session]],
    client: TestClient,
) -> Generator[Session, None, None]:
    """Provide a direct Session for test inspection bound to the seeded test database."""
    _, session_factory = test_db_setup
    session = session_factory()
    try:
        yield session
    finally:
        session.close()
