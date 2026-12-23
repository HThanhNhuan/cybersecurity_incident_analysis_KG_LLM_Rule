"""Application persistence database configuration and session management.

Provides synchronous SQLite engine, DeclarativeBase, session factories,
and explicit database schema initialization for the application layer.
"""

from __future__ import annotations

import contextlib
import os
from pathlib import Path
from typing import Generator, Optional

from sqlalchemy import Engine, create_engine, event
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

# Default database path relative to repository root
REPO_ROOT = Path(__file__).resolve().parent.parent.parent
DEFAULT_DB_DIR = REPO_ROOT / "data"
DEFAULT_DB_PATH = DEFAULT_DB_DIR / "app.db"
DEFAULT_DB_URL = f"sqlite:///{DEFAULT_DB_PATH.as_posix()}"


class Base(DeclarativeBase):
    """Declarative base class for all application persistence models."""

    pass


@event.listens_for(Engine, "connect")
def _enforce_sqlite_foreign_keys(dbapi_connection, connection_record):
    """Enforce foreign key constraints on SQLite connections."""
    try:
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON;")
        cursor.close()
    except Exception:
        # Ignore if not SQLite
        pass


def get_engine(db_url: Optional[str] = None, echo: bool = False) -> Engine:
    """Create a synchronous SQLAlchemy engine.

    Args:
        db_url: Database URL. Defaults to data/app.db SQLite path.
        echo: Whether to echo SQL statements.

    Returns:
        Configured SQLAlchemy Engine.
    """
    url = db_url or os.getenv("APP_DATABASE_URL", DEFAULT_DB_URL)

    if url.startswith("sqlite"):
        # Ensure parent directory exists if using file-based SQLite
        if not url.startswith("sqlite:///:memory:") and "///" in url:
            path_part = url.split("///", 1)[1]
            if path_part:
                parent_dir = Path(path_part).parent
                parent_dir.mkdir(parents=True, exist_ok=True)

        return create_engine(
            url,
            connect_args={"check_same_thread": False},
            echo=echo,
        )

    return create_engine(url, echo=echo)


def get_session_factory(engine: Optional[Engine] = None) -> sessionmaker[Session]:
    """Create a sessionmaker factory bound to the given or default engine.

    Args:
        engine: SQLAlchemy Engine. If None, default engine is created.

    Returns:
        Configured sessionmaker.
    """
    eng = engine or get_engine()
    return sessionmaker(bind=eng, class_=Session, expire_on_commit=False)


def _ensure_nullable_validated_confidence(eng: Engine) -> None:
    """Safely migrate legacy SQLite detection_specifications.validated_confidence to NULLable."""
    if eng.dialect.name != "sqlite":
        return
    with eng.begin() as conn:
        cols = conn.exec_driver_sql("PRAGMA table_info(detection_specifications)").fetchall()
        if not cols:
            return
        val_col = next((c for c in cols if c[1] == "validated_confidence"), None)
        if not val_col or val_col[3] == 0:
            return
        conn.exec_driver_sql("PRAGMA foreign_keys=OFF")
        conn.exec_driver_sql(
            """
            CREATE TABLE detection_specifications_new (
                id VARCHAR(36) NOT NULL PRIMARY KEY,
                generation_run_id VARCHAR(36) NOT NULL,
                title VARCHAR(255) NOT NULL,
                validation_status VARCHAR(32) NOT NULL,
                validated_confidence FLOAT,
                attack_techniques JSON NOT NULL,
                log_source JSON NOT NULL,
                selection_conditions JSON NOT NULL,
                filters JSON NOT NULL,
                condition VARCHAR(255) NOT NULL,
                spec_hash VARCHAR(64) NOT NULL,
                generated_at DATETIME NOT NULL,
                FOREIGN KEY(generation_run_id) REFERENCES generation_runs (id)
            )
            """
        )
        conn.exec_driver_sql(
            """
            INSERT INTO detection_specifications_new (
                id, generation_run_id, title, validation_status, validated_confidence,
                attack_techniques, log_source, selection_conditions, filters,
                condition, spec_hash, generated_at
            )
            SELECT
                id, generation_run_id, title, validation_status, validated_confidence,
                attack_techniques, log_source, selection_conditions, filters,
                condition, spec_hash, generated_at
            FROM detection_specifications
            """
        )
        conn.exec_driver_sql("DROP TABLE detection_specifications")
        conn.exec_driver_sql("ALTER TABLE detection_specifications_new RENAME TO detection_specifications")
        conn.exec_driver_sql(
            "CREATE INDEX IF NOT EXISTS ix_detection_specifications_generation_run_id "
            "ON detection_specifications (generation_run_id)"
        )
        conn.exec_driver_sql("PRAGMA foreign_keys=ON")


def init_db(engine: Optional[Engine] = None) -> None:
    """Initialize database tables.

    MUST be called explicitly; tables are not created on module import.

    Args:
        engine: Target engine. Defaults to standard engine if not supplied.
    """
    # Import models here to ensure they are registered with Base.metadata
    import backend.persistence.models  # noqa: F401

    eng = engine or get_engine()
    Base.metadata.create_all(bind=eng)
    _ensure_nullable_validated_confidence(eng)


def reset_db(engine: Optional[Engine] = None) -> None:
    """Drop and recreate all database tables (for testing/setup).

    Args:
        engine: Target engine.
    """
    import backend.persistence.models  # noqa: F401

    eng = engine or get_engine()
    Base.metadata.drop_all(bind=eng)
    Base.metadata.create_all(bind=eng)


@contextlib.contextmanager
def get_session(engine: Optional[Engine] = None) -> Generator[Session, None, None]:
    """Provide a transactional scope around a series of operations.

    Args:
        engine: Target engine.

    Yields:
        Active SQLAlchemy Session.
    """
    factory = get_session_factory(engine)
    session = factory()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()

