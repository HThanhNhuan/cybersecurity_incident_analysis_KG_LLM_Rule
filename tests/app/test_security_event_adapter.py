"""Tests for scripts/security_event_adapter.py."""

from __future__ import annotations

import json
from pathlib import Path
import pytest

from scripts.security_event_adapter import (
    RESERVED_TICKET_IDS,
    SimulatorEvent,
    adapt_event_to_ticket_request,
    generate_deterministic_ticket_id,
    validate_simulator_event,
)

FIXTURES_DIR = Path(__file__).resolve().parent.parent.parent / "scripts" / "fixtures" / "security_events"


def test_case_01_fixture_parses_successfully() -> None:
    """1. Case 01 fixture parses successfully."""
    fixture_path = FIXTURES_DIR / "case_01_powershell_encoded.json"
    assert fixture_path.exists(), f"Fixture missing at {fixture_path}"

    with open(fixture_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    event = SimulatorEvent.from_dict(data)
    assert event.event_type == "process_creation"
    assert event.image == "powershell.exe"
    assert event.severity == "HIGH"
    assert "powershell.exe -NoP" in (event.command_line or "")

    validate_simulator_event(event)


def test_case_02_fixture_parses_successfully() -> None:
    """Case 02 fixture parses successfully."""
    fixture_path = FIXTURES_DIR / "case_02_scheduled_task.json"
    assert fixture_path.exists(), f"Fixture missing at {fixture_path}"

    with open(fixture_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    event = SimulatorEvent.from_dict(data)
    assert event.event_type == "process_creation"
    assert event.image == "schtasks.exe"
    assert event.severity == "HIGH"

    validate_simulator_event(event)


def test_adapter_output_exact_fields() -> None:
    """2 & 3. Adapter output contains exactly ticket_id, title, severity, raw_content with no extra fields."""
    fixture_path = FIXTURES_DIR / "case_01_powershell_encoded.json"
    with open(fixture_path, "r", encoding="utf-8") as f:
        event = SimulatorEvent.from_dict(json.load(f))

    payload = adapt_event_to_ticket_request(event)

    expected_keys = {"ticket_id", "title", "severity", "raw_content"}
    assert set(payload.keys()) == expected_keys
    assert isinstance(payload["ticket_id"], str) and payload["ticket_id"]
    assert isinstance(payload["title"], str) and payload["title"]
    assert isinstance(payload["severity"], str) and payload["severity"] == "HIGH"
    assert isinstance(payload["raw_content"], str) and payload["raw_content"]

    # Verify forbidden APP-3 fields are absent
    forbidden = {"description", "source_type", "source_metadata", "raw_observables", "browser_telemetry"}
    assert not any(k in payload for k in forbidden)


def test_deterministic_ticket_id_stability() -> None:
    """4. Deterministic ticket ID is stable for identical input."""
    fixture_path = FIXTURES_DIR / "case_01_powershell_encoded.json"
    with open(fixture_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    event1 = SimulatorEvent.from_dict(data)
    event2 = SimulatorEvent.from_dict(data)

    id1 = generate_deterministic_ticket_id(event1)
    id2 = generate_deterministic_ticket_id(event2)
    assert id1 == id2
    assert id1.startswith("TICKET-DEMO-")


def test_different_event_yields_different_deterministic_id() -> None:
    """5. Different event content yields different deterministic ID."""
    with open(FIXTURES_DIR / "case_01_powershell_encoded.json", "r", encoding="utf-8") as f:
        event1 = SimulatorEvent.from_dict(json.load(f))
    with open(FIXTURES_DIR / "case_02_scheduled_task.json", "r", encoding="utf-8") as f:
        event2 = SimulatorEvent.from_dict(json.load(f))

    id1 = generate_deterministic_ticket_id(event1)
    id2 = generate_deterministic_ticket_id(event2)
    assert id1 != id2


def test_invalid_severity_fails() -> None:
    """6. Invalid severity fails validation."""
    event = SimulatorEvent(
        event_type="process_creation",
        severity="SUPER_CRITICAL",
        image="powershell.exe",
        command_line="powershell.exe -enc test",
    )
    with pytest.raises(ValueError, match="Invalid severity"):
        validate_simulator_event(event)


def test_missing_command_line_fails_for_process_creation() -> None:
    """7. Missing command_line for process_creation fails."""
    event = SimulatorEvent(
        event_type="process_creation",
        severity="HIGH",
        image="powershell.exe",
        command_line="",
    )
    with pytest.raises(ValueError, match="command_line"):
        validate_simulator_event(event)


def test_missing_image_fails_for_process_creation() -> None:
    """Missing image for process_creation fails."""
    event = SimulatorEvent(
        event_type="process_creation",
        severity="HIGH",
        image="",
        command_line="powershell.exe -enc test",
    )
    with pytest.raises(ValueError, match="image"):
        validate_simulator_event(event)


def test_reserved_ticket_ids_rejected() -> None:
    """Reserved authoritative ticket IDs cannot be used."""
    fixture_path = FIXTURES_DIR / "case_01_powershell_encoded.json"
    with open(fixture_path, "r", encoding="utf-8") as f:
        event = SimulatorEvent.from_dict(json.load(f))

    for reserved_id in RESERVED_TICKET_IDS:
        with pytest.raises(ValueError, match="reserved"):
            adapt_event_to_ticket_request(event, ticket_id=reserved_id)

