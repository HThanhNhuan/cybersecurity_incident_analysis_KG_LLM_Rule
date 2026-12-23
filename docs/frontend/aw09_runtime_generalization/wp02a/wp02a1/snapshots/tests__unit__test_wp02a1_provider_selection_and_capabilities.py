"""WP02A.1 Offline Tests for CHG-01 (Strict Provider Selection) and CHG-02 (Capabilities Contract).

Guarantees zero external network requests via a global socket connect blocker.
"""

from __future__ import annotations

import os
import socket
from unittest.mock import patch

import pytest

from backend.application.integration.controlled_demo_llm_provider import ControlledDemoLLMProvider
from backend.application.integration.llm_runtime_factory import (
    LLMConfigurationConflictError,
    LLMConfigurationError,
    LLMExecutionPolicyError,
    LLMProviderSelectionError,
    LLMRuntimeFactory,
)
from backend.application.integration.research_runtime_factory import ResearchRuntimeFactory
from backend.detection_spec.gemini_provider import (
    GeminiKeyMissingError,
    GeminiLiveDisabledError,
    GeminiModelMissingError,
    GeminiProvider,
)
from backend.detection_spec.llm_provider import FakeLLMProvider
from backend.detection_spec.openai_provider import (
    OpenAIKeyMissingError,
    OpenAILiveDisabledError,
    OpenAIModelMissingError,
    OpenAIResponsesProvider,
)


@pytest.fixture(autouse=True)
def _block_outbound_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Reject any non-localhost TCP connection to guarantee 100% offline execution."""
    orig_connect = socket.socket.connect

    def _guarded_connect(self, address):
        host = str(address[0]) if isinstance(address, tuple) and address else str(address)
        if host not in ("127.0.0.1", "::1", "localhost"):
            raise AssertionError(f"Offline test attempted outbound network connect to {address!r}")
        return orig_connect(self, address)

    monkeypatch.setattr(socket.socket, "connect", _guarded_connect)


def test_auto_disabled_by_default() -> None:
    with patch.dict(os.environ, {}, clear=True):
        assert LLMRuntimeFactory.get_execution_policy() == "auto"
        assert LLMRuntimeFactory.probe_readiness() == "DISABLED"
        assert LLMRuntimeFactory.get_llm_provider() is None


def test_external_strict_gemini_selection_and_fail_closed() -> None:
    env_ok = {
        "LLM_EXECUTION_POLICY": "external_strict",
        "LLM_PROVIDER": "gemini",
        "GEMINI_LIVE_ENABLED": "true",
        "GEMINI_API_KEY": "AIzaFakeTestKeyForOfflineUnitTesting12345",
        "GEMINI_MODEL": "gemini-2.5-flash",
    }
    with patch.dict(os.environ, env_ok, clear=True):
        p = LLMRuntimeFactory.get_llm_provider()
        assert isinstance(p, GeminiProvider)
        assert p.model == "gemini-2.5-flash"
        detail = LLMRuntimeFactory.probe_readiness_detail()
        assert detail["status"] == "AVAILABLE"
        assert detail["readiness_state"] == "configured_unverified"
        assert detail["external_execution_verified"] is False

    # Missing GEMINI_API_KEY
    with patch.dict(
        os.environ,
        {
            "LLM_EXECUTION_POLICY": "external_strict",
            "LLM_PROVIDER": "gemini",
            "GEMINI_LIVE_ENABLED": "true",
            "GEMINI_MODEL": "gemini-2.5-flash",
        },
        clear=True,
    ):
        assert LLMRuntimeFactory.probe_readiness() == "NOT_CONFIGURED"
        with pytest.raises(GeminiKeyMissingError) as exc_info:
            LLMRuntimeFactory.get_llm_provider()
        assert exc_info.value.telemetry is not None
        assert exc_info.value.telemetry.attempt_count == 0
        assert exc_info.value.telemetry.execution_status == "NOT_DISPATCHED_CONFIG_ERROR"

    # Missing GEMINI_MODEL must fail closed (no silent fallback to gemini-2.5-flash)
    with patch.dict(
        os.environ,
        {
            "LLM_EXECUTION_POLICY": "external_strict",
            "LLM_PROVIDER": "gemini",
            "GEMINI_LIVE_ENABLED": "true",
            "GEMINI_API_KEY": "AIzaFakeTestKeyForOfflineUnitTesting12345",
        },
        clear=True,
    ):
        assert LLMRuntimeFactory.probe_readiness() == "NOT_CONFIGURED"
        with pytest.raises(GeminiModelMissingError) as exc_info:
            LLMRuntimeFactory.get_llm_provider()
        assert exc_info.value.telemetry is not None
        assert exc_info.value.telemetry.sanitized_error_code == "GEMINI_MODEL_MISSING"

    # Disabled live flag under external_strict must fail closed
    with patch.dict(
        os.environ,
        {
            "LLM_EXECUTION_POLICY": "external_strict",
            "LLM_PROVIDER": "gemini",
            "GEMINI_LIVE_ENABLED": "false",
            "GEMINI_API_KEY": "AIzaFakeTestKey",
            "GEMINI_MODEL": "gemini-2.5-flash",
        },
        clear=True,
    ):
        with pytest.raises(GeminiLiveDisabledError) as exc_info:
            LLMRuntimeFactory.get_llm_provider()
        assert exc_info.value.telemetry is not None
        assert exc_info.value.telemetry.attempt_count == 0


def test_external_strict_openai_selection_and_no_controlled_fallback() -> None:
    with patch.dict(
        os.environ,
        {
            "LLM_EXECUTION_POLICY": "external_strict",
            "LLM_PROVIDER": "openai",
            "OPENAI_LIVE_ENABLED": "true",
            "OPENAI_API_KEY": "sk-test-openai-mock-key-123456",
            "OPENAI_MODEL": "gpt-4o-mini",
        },
        clear=True,
    ):
        p = LLMRuntimeFactory.get_llm_provider()
        assert isinstance(p, OpenAIResponsesProvider)
        assert p.model == "gpt-4o-mini"

    # Missing OpenAI key -> fail closed
    with patch.dict(
        os.environ,
        {
            "LLM_EXECUTION_POLICY": "external_strict",
            "LLM_PROVIDER": "openai",
            "OPENAI_LIVE_ENABLED": "true",
            "OPENAI_MODEL": "gpt-4o-mini",
        },
        clear=True,
    ):
        with pytest.raises(OpenAIKeyMissingError):
            LLMRuntimeFactory.get_llm_provider()

    # Missing OpenAI model -> fail closed
    with patch.dict(
        os.environ,
        {
            "LLM_EXECUTION_POLICY": "external_strict",
            "LLM_PROVIDER": "openai",
            "OPENAI_LIVE_ENABLED": "true",
            "OPENAI_API_KEY": "sk-test-openai-mock-key-123456",
        },
        clear=True,
    ):
        with pytest.raises(OpenAIModelMissingError):
            LLMRuntimeFactory.get_llm_provider()

    # Disabled live under external_strict never falls back to controlled demo
    with patch.dict(
        os.environ,
        {
            "LLM_EXECUTION_POLICY": "external_strict",
            "LLM_PROVIDER": "openai",
            "OPENAI_LIVE_ENABLED": "false",
        },
        clear=True,
    ):
        with pytest.raises(OpenAILiveDisabledError):
            LLMRuntimeFactory.get_llm_provider()


def test_conflicting_and_invalid_policy_flags_rejected() -> None:
    conflict_cases = [
        {"LLM_EXECUTION_POLICY": "external_strict", "CONTROLLED_LLM_ENABLED": "true"},
        {"LLM_EXECUTION_POLICY": "external_strict", "LLM_PROVIDER": "controlled"},
        {"LLM_EXECUTION_POLICY": "controlled_only", "OPENAI_LIVE_ENABLED": "true"},
        {"LLM_EXECUTION_POLICY": "controlled_only", "GEMINI_LIVE_ENABLED": "true"},
        {"LLM_EXECUTION_POLICY": "controlled_only", "LLM_PROVIDER": "gemini"},
        {"LLM_PROVIDER": "controlled", "GEMINI_LIVE_ENABLED": "true"},
        {"LLM_PROVIDER": "gemini", "OPENAI_LIVE_ENABLED": "true"},
        {"LLM_PROVIDER": "openai", "GEMINI_LIVE_ENABLED": "true"},
        {"OPENAI_LIVE_ENABLED": "true", "GEMINI_LIVE_ENABLED": "true"},
    ]
    for env_case in conflict_cases:
        with patch.dict(os.environ, env_case, clear=True):
            assert LLMRuntimeFactory.probe_readiness() == "NOT_CONFIGURED"
            with pytest.raises(LLMConfigurationConflictError) as exc_info:
                LLMRuntimeFactory.get_llm_provider()
            assert exc_info.value.telemetry is not None
            assert exc_info.value.telemetry.attempt_count == 0

    with patch.dict(os.environ, {"LLM_EXECUTION_POLICY": "bogus_policy"}, clear=True):
        assert LLMRuntimeFactory.probe_readiness() == "NOT_CONFIGURED"
        with pytest.raises(LLMExecutionPolicyError):
            LLMRuntimeFactory.get_llm_provider()

    with patch.dict(os.environ, {"LLM_PROVIDER": "anthropic"}, clear=True):
        assert LLMRuntimeFactory.probe_readiness() == "NOT_CONFIGURED"
        with pytest.raises(LLMProviderSelectionError):
            LLMRuntimeFactory.get_llm_provider()


def test_controlled_only_policy_and_test_override_isolation() -> None:
    # controlled_only with CONTROLLED_LLM_ENABLED=false fails closed
    with patch.dict(
        os.environ,
        {"LLM_EXECUTION_POLICY": "controlled_only", "CONTROLLED_LLM_ENABLED": "false"},
        clear=True,
    ):
        assert LLMRuntimeFactory.probe_readiness() == "DISABLED"
        with pytest.raises(LLMConfigurationError) as exc_info:
            LLMRuntimeFactory.get_llm_provider()
        assert exc_info.value.error_code == "CONTROLLED_LLM_DISABLED"

    # controlled_only with CONTROLLED_LLM_ENABLED=true returns ControlledDemoLLMProvider
    with patch.dict(
        os.environ,
        {"LLM_EXECUTION_POLICY": "controlled_only", "CONTROLLED_LLM_ENABLED": "true"},
        clear=True,
    ):
        assert LLMRuntimeFactory.probe_readiness() == "AVAILABLE_CONTROLLED"
        assert isinstance(LLMRuntimeFactory.get_llm_provider(), ControlledDemoLLMProvider)

    # external_strict rejects non-external test_provider_override
    fake = FakeLLMProvider(canned_response={"ok": True})
    with patch.dict(os.environ, {"LLM_EXECUTION_POLICY": "external_strict"}, clear=True):
        with pytest.raises(LLMConfigurationConflictError):
            LLMRuntimeFactory.get_llm_provider(test_provider_override=fake)

    # auto allows argument-scoped test_provider_override without mutating future calls
    with patch.dict(os.environ, {}, clear=True):
        assert LLMRuntimeFactory.get_llm_provider(test_provider_override=fake) is fake
        assert LLMRuntimeFactory.get_llm_provider() is None

