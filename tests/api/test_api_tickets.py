"""Tests for Tickets API endpoints: ingestion, listing, and inspection."""

from __future__ import annotations

import hashlib
from fastapi.testclient import TestClient


def test_create_ticket_success(client: TestClient) -> None:
    """POST /api/v1/tickets ingests a new security ticket and returns 201."""
    payload = {
        "ticket_id": "TICKET-TEST-CREATE-001",
        "title": "Suspicious PowerShell Execution Incident",
        "severity": "HIGH",
        "raw_content": "Attacker executed powershell.exe -EncodedCommand d2hvYW1p",
    }
    resp = client.post("/api/v1/tickets", json=payload)
    assert resp.status_code == 201
    data = resp.json()

    assert data["ticket_id"] == "TICKET-TEST-CREATE-001"
    assert data["title"] == payload["title"]
    assert data["severity"] == "HIGH"
    assert data["status"] == "INGESTED"
    assert data["raw_content"] == payload["raw_content"]

    expected_hash = hashlib.sha256(payload["raw_content"].encode("utf-8")).hexdigest()
    assert data["raw_hash"] == expected_hash
    assert isinstance(data["observables"], list)
    assert isinstance(data["quality_gate_result"], dict)
    assert "status" in data["quality_gate_result"]
    assert len(data["id"]) == 36


def test_create_ticket_duplicate_conflict(client: TestClient) -> None:
    """POST /api/v1/tickets returns 409 Conflict for existing business ticket_id."""
    # TICKET-LLM-001 is already seeded as part of Case 01
    payload = {
        "ticket_id": "TICKET-LLM-001",
        "title": "Duplicate Ticket",
        "severity": "HIGH",
        "raw_content": "Some report text.",
    }
    resp = client.post("/api/v1/tickets", json=payload)
    assert resp.status_code == 409
    data = resp.json()
    assert data["error"]["code"] == "DUPLICATE_TICKET_ID"
    assert "already exists" in data["error"]["message"]


def test_create_ticket_invalid_severity(client: TestClient) -> None:
    """POST /api/v1/tickets returns 422 for unsupported severity level."""
    payload = {
        "ticket_id": "TICKET-INVALID-SEV-001",
        "title": "Invalid Severity Ticket",
        "severity": "SUPER_CRITICAL",
        "raw_content": "Some report text.",
    }
    resp = client.post("/api/v1/tickets", json=payload)
    assert resp.status_code == 422
    data = resp.json()
    assert data["error"]["code"] == "VALIDATION_ERROR"


def test_create_ticket_extra_fields_forbidden(client: TestClient) -> None:
    """POST /api/v1/tickets rejects extra fields due to extra='forbid'."""
    payload = {
        "ticket_id": "TICKET-EXTRA-FIELDS-001",
        "title": "Extra Fields Ticket",
        "severity": "MEDIUM",
        "raw_content": "Some report text.",
        "extra_field": "forbidden_value",
    }
    resp = client.post("/api/v1/tickets", json=payload)
    assert resp.status_code == 422
    data = resp.json()
    assert data["error"]["code"] == "VALIDATION_ERROR"


def test_list_tickets_pagination_and_filter(client: TestClient) -> None:
    """GET /api/v1/tickets supports pagination, limit, offset, and severity filtering."""
    # There are 3 seeded tickets (TICKET-LLM-001 [HIGH], TICKET-ST2-002 [MEDIUM], TICKET-DS-003 [HIGH])
    resp = client.get("/api/v1/tickets?limit=2&offset=0")
    assert resp.status_code == 200
    data = resp.json()
    assert data["limit"] == 2
    assert data["offset"] == 0
    assert len(data["items"]) == 2
    assert data["total"] >= 3

    # Filter by severity
    resp_med = client.get("/api/v1/tickets?severity=MEDIUM")
    assert resp_med.status_code == 200
    data_med = resp_med.json()
    assert all(t["severity"] == "MEDIUM" for t in data_med["items"])


def test_get_ticket_by_uuid_and_business_id(client: TestClient) -> None:
    """GET /api/v1/tickets/{ticket_id} retrieves by either UUID or business ID."""
    # Query by business ID
    resp_biz = client.get("/api/v1/tickets/TICKET-LLM-001")
    assert resp_biz.status_code == 200
    ticket_data = resp_biz.json()
    assert ticket_data["ticket_id"] == "TICKET-LLM-001"
    uuid_id = ticket_data["id"]

    # Query by internal UUID
    resp_uuid = client.get(f"/api/v1/tickets/{uuid_id}")
    assert resp_uuid.status_code == 200
    assert resp_uuid.json()["ticket_id"] == "TICKET-LLM-001"


def test_get_ticket_not_found(client: TestClient) -> None:
    """GET /api/v1/tickets/{ticket_id} returns 404 for unknown ticket."""
    resp = client.get("/api/v1/tickets/TICKET-DOES-NOT-EXIST")
    assert resp.status_code == 404
    data = resp.json()
    assert data["error"]["code"] == "RESOURCE_NOT_FOUND"

