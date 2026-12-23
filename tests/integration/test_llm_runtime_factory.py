"""Integration tests for LLMRuntimeFactory."""

from __future__ import annotations

import os
from unittest.mock import patch
import pytest

from backend.application.integration.llm_runtime_factory import LLMRuntimeFactory
from backend.detection_spec.llm_provider import FakeLLMProvider
from backend.detection_spec.openai_provider import (
    OpenAIKeyMissingError,
    OpenAIModelMissingError,
    OpenAIResponsesProvider,
)


def test_llm_runtime_factory_disabled_by_default(monkeypatch):
    """Verify factory returns None when OPENAI_LIVE_ENABLED is false."""
    monkeypatch.setenv("OPENAI_LIVE_ENABLED", "false")
    provider = LLMRuntimeFactory.get_llm_provider()
    assert provider is None


def test_llm_runtime_factory_returns_explicit_test_provider():
    """Verify explicit test provider injection for controlled testing."""
    test_provider = FakeLLMProvider()
    provider = LLMRuntimeFactory.get_llm_provider(test_provider_override=test_provider)
    assert provider is test_provider


def test_llm_runtime_factory_live_enabled_with_valid_config(monkeypatch):
    """Verify OpenAIResponsesProvider is instantiated when live enabled with credentials."""
    monkeypatch.setenv("OPENAI_LIVE_ENABLED", "true")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test-key-mock-12345")
    monkeypatch.setenv("OPENAI_MODEL", "gpt-4o-mini")

    provider = LLMRuntimeFactory.get_llm_provider()
    assert isinstance(provider, OpenAIResponsesProvider)


def test_llm_runtime_factory_fails_closed_when_key_missing(monkeypatch):
    """Verify fail-closed error when live enabled but API key is missing."""
    monkeypatch.setenv("OPENAI_LIVE_ENABLED", "true")
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.setenv("OPENAI_MODEL", "gpt-4o-mini")

    with pytest.raises(OpenAIKeyMissingError):
        LLMRuntimeFactory.get_llm_provider()


def test_llm_runtime_factory_fails_closed_when_model_missing(monkeypatch):
    """Verify fail-closed error when live enabled but model is missing."""
    monkeypatch.setenv("OPENAI_LIVE_ENABLED", "true")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test-key-mock-12345")
    monkeypatch.delenv("OPENAI_MODEL", raising=False)

    with pytest.raises(OpenAIModelMissingError):
        LLMRuntimeFactory.get_llm_provider()

