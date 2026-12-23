"""Integration tests for application capability readiness probing and scientific boundaries."""

from __future__ import annotations

import os
from pathlib import Path
import pytest
from fastapi.testclient import TestClient

from backend.api.main import create_app
from backend.application.integration import LLMRuntimeFactory, ResearchRuntimeFactory


@pytest.fixture
def api_client() -> TestClient:
    """Create test client for capabilities API testing."""
    app = create_app()
    return TestClient(app)


def test_capabilities_runtime_disabled_reports_not_configured(api_client: TestClient):
    """Verify that when RESEARCH_RUNTIME_ENABLED is false, research components report NOT_CONFIGURED."""
    ResearchRuntimeFactory.set_enabled(False)
    try:
        resp = api_client.get("/api/v1/capabilities")
        assert resp.status_code == 200
        data = resp.json()

        components = data["components"]
        assert components["retrieval"] == "NOT_CONFIGURED"
        assert components["knowledge_graph"] == "NOT_CONFIGURED"
        assert components["grounding_adapter"] == "NOT_CONFIGURED"
        assert data["live_generation"]["status"] == "LIMITED"
    finally:
        ResearchRuntimeFactory.set_enabled(None)


def test_capabilities_enabled_missing_artifacts_reports_not_configured(tmp_path: Path):
    """Verify that enabling runtime with missing/empty artifacts does NOT falsely report AVAILABLE."""
    ResearchRuntimeFactory.set_enabled(True)
    try:
        # Point to empty temp directory lacking retrieval/KG artifacts
        status_ret = ResearchRuntimeFactory.probe_retrieval_status(repo_root=tmp_path)
        status_kg = ResearchRuntimeFactory.probe_graph_status(repo_root=tmp_path)

        assert status_ret == "NOT_CONFIGURED"
        assert status_kg == "NOT_CONFIGURED"
    finally:
        ResearchRuntimeFactory.set_enabled(None)


def test_capabilities_llm_flag_enabled_missing_config_reports_not_configured(monkeypatch):
    """Verify that OPENAI_LIVE_ENABLED=true without API key or model reports NOT_CONFIGURED."""
    monkeypatch.setenv("OPENAI_LIVE_ENABLED", "true")
    monkeypatch.setenv("GEMINI_LIVE_ENABLED", "false")
    monkeypatch.setenv("OLLAMA_LIVE_ENABLED", "false")
    monkeypatch.setenv("CONTROLLED_LLM_ENABLED", "false")
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_MODEL", raising=False)

    status = LLMRuntimeFactory.probe_readiness()
    assert status == "NOT_CONFIGURED"


def test_capabilities_llm_flag_disabled_reports_disabled(monkeypatch):
    """Verify that OPENAI_LIVE_ENABLED=false reports DISABLED when all other providers are disabled."""
    monkeypatch.setenv("OPENAI_LIVE_ENABLED", "false")
    monkeypatch.setenv("GEMINI_LIVE_ENABLED", "false")
    monkeypatch.setenv("OLLAMA_LIVE_ENABLED", "false")
    monkeypatch.setenv("CONTROLLED_LLM_ENABLED", "false")
    status = LLMRuntimeFactory.probe_readiness()
    assert status == "DISABLED"


def test_capabilities_valid_initialized_runtime_reports_available():
    """Verify that with valid artifacts and enabled runtime, retrieval and graph report AVAILABLE."""
    ResearchRuntimeFactory.set_enabled(True)
    try:
        repo_root = ResearchRuntimeFactory.resolve_repo_root()
        status_ret = ResearchRuntimeFactory.probe_retrieval_status(repo_root=repo_root)
        status_kg = ResearchRuntimeFactory.probe_graph_status(repo_root=repo_root)
        status_grn = ResearchRuntimeFactory.probe_grounding_status(repo_root=repo_root)

        assert status_ret == "AVAILABLE"
        assert status_kg == "AVAILABLE"
        assert status_grn == "AVAILABLE"
    finally:
        ResearchRuntimeFactory.set_enabled(None)


def test_capabilities_probing_requires_no_external_network_requests(monkeypatch, api_client: TestClient):
    """Verify that GET /api/v1/capabilities makes zero external network socket calls."""
    import socket

    orig_connect = socket.socket.connect

    def _check_external_connect(self, address, *args, **kwargs):
        host = address[0] if isinstance(address, tuple) else address
        if host not in ("127.0.0.1", "localhost", "::1"):
            raise AssertionError(f"Prohibited external network call to {address} during capabilities check!")
        return orig_connect(self, address, *args, **kwargs)

    monkeypatch.setattr(socket.socket, "connect", _check_external_connect)

    resp = api_client.get("/api/v1/capabilities")
    assert resp.status_code == 200
    data = resp.json()
    assert "components" in data
    assert data["frozen_demo"]["status"] == "AVAILABLE"


def test_capabilities_live_generation_remains_limited_unless_all_ready(api_client: TestClient, monkeypatch):
    """Verify live_generation remains LIMITED when external LLM is not configured."""
    ResearchRuntimeFactory.set_enabled(True)
    monkeypatch.setenv("OPENAI_LIVE_ENABLED", "false")
    monkeypatch.setenv("GEMINI_LIVE_ENABLED", "false")
    monkeypatch.setenv("OLLAMA_LIVE_ENABLED", "false")
    monkeypatch.setenv("CONTROLLED_LLM_ENABLED", "false")
    try:
        resp = api_client.get("/api/v1/capabilities")
        assert resp.status_code == 200
        data = resp.json()

        assert data["live_generation"]["status"] == "LIMITED"
        assert "limited" in data["live_generation"]["description"].lower()
    finally:
        ResearchRuntimeFactory.set_enabled(None)
