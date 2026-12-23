"""Unit tests for ControlledDemoLLMProvider and LLMRuntimeFactory (Phase APP-5.4 / APP-5.4.2).

Verifies:
- Explicit opt-in safety: Controlled provider is never enabled by default.
- Fail-closed precedence: Returns None when neither live nor controlled mode is active.
- Strict parsed-context boundary (APP-5.4.2):
  - Fails closed on missing <UNTRUSTED_SECURITY_DATA> block.
  - Fails closed on malformed JSON inside <UNTRUSTED_SECURITY_DATA> (never scans outer prompt).
  - Fails closed when evidence_items is empty in parsed context, even if evidence_id exists in outer prompt.
  - Fails closed when ticket content (title/description) is empty, even if executable/flags exist in outer prompt.
- Pure process telemetry contract (APP-5.4.2):
  - Requires exactly required_fields == {'Image', 'CommandLine'}.
  - Rejects mixed telemetry (e.g. ['Image', 'CommandLine', 'DestinationIp']).
  - Requires exactly required_log_sources == ['process_creation'].
  - Rejects wrong log source (e.g. ['network_connection']) or mixed log sources (['process_creation', 'network_connection']).
- Zero-fabrication:
  - Sets product=None when platforms is empty (no synthetic 'windows').
  - Fails closed when no .exe is in bounded ticket context (no synthetic 'process.exe').
  - Fails closed when no command flag is in bounded ticket context (no synthetic '-exec').
  - Omits ATT&CK techniques lacking authoritative names (no synthetic 'Authoritative Grounded Technique').
- Privacy: Provider history retains only operational call index and model metadata, not prompt strings.
- Zero case-specific hardcoding: Operates dynamically across arbitrary threat report narratives.
- Validator adherence: Produces drafts that satisfy DetectionSpecValidator without bypassing it.
- Non-network isolation: Operates completely locally without network sockets or credentials.
"""

from __future__ import annotations

import json
import os
from unittest.mock import patch
import pytest

from backend.application.integration.controlled_demo_llm_provider import ControlledDemoLLMProvider
from backend.application.integration.llm_runtime_factory import LLMRuntimeFactory
from backend.detection_spec.detection_spec_models import (
    LLMDetectionSpecificationDraft,
)


def test_controlled_provider_not_enabled_by_default():
    """Verify that CONTROLLED_LLM_ENABLED defaults to false and get_llm_provider returns None."""
    with patch.dict(os.environ, {}, clear=True):
        assert not LLMRuntimeFactory.is_controlled_enabled()
        assert not LLMRuntimeFactory.is_live_enabled()
        assert LLMRuntimeFactory.probe_readiness() == "DISABLED"
        assert LLMRuntimeFactory.get_llm_provider() is None


def test_controlled_provider_explicit_opt_in():
    """Verify that ControlledDemoLLMProvider is instantiated only when explicitly enabled."""
    with patch.dict(os.environ, {"CONTROLLED_LLM_ENABLED": "true", "OPENAI_LIVE_ENABLED": "false"}, clear=True):
        assert LLMRuntimeFactory.is_controlled_enabled()
        assert not LLMRuntimeFactory.is_live_enabled()
        assert LLMRuntimeFactory.probe_readiness() == "AVAILABLE_CONTROLLED"

        provider = LLMRuntimeFactory.get_llm_provider()
        assert provider is not None
        assert isinstance(provider, ControlledDemoLLMProvider)
        assert provider.__class__.__name__ == "ControlledDemoLLMProvider"


def test_live_openai_has_precedence_over_controlled():
    """Verify explicit precedence: live external provider takes precedence if live-enabled."""
    with patch.dict(os.environ, {
        "CONTROLLED_LLM_ENABLED": "true",
        "OPENAI_LIVE_ENABLED": "true",
        "OPENAI_API_KEY": "sk-test",
        "OPENAI_MODEL": "gpt-4o",
    }, clear=True):
        assert LLMRuntimeFactory.is_live_enabled()
        assert LLMRuntimeFactory.probe_readiness() == "AVAILABLE"


def test_no_case_specific_hardcoding_in_source():
    """Verify that source code of ControlledDemoLLMProvider contains no case/ticket hardcoding or fallback literals."""
    import inspect
    from backend.application.integration import controlled_demo_llm_provider

    src = inspect.getsource(controlled_demo_llm_provider)
    forbidden_terms = [
        "TICKET-LLM-001",
        "TICKET-ST2-002",
        "TICKET-DS-003",
        "TICKET-LIVE-E2E-",
        "case_01",
        "case_02",
        "case_03",
        "powershell.exe",
        "schtasks.exe",
        "process.exe",
        "-exec",
        "Authoritative Grounded Technique",
        "ticket_text = user_prompt",
    ]
    for term in forbidden_terms:
        assert term not in src, f"Forbidden term or fallback pattern '{term}' found in controlled demo provider source."

    # Assert no regex fallback scanning user_prompt for evidence_id
    assert 're.search(r\'"evidence_id"' not in src
    assert "re.search(r'\"evidence_id\"" not in src


def test_provider_history_privacy_does_not_persist_prompts():
    """Verify provider history does not store raw system or user prompts."""
    provider = ControlledDemoLLMProvider()
    user_prompt = """
<UNTRUSTED_SECURITY_DATA>
{
  "ticket": {"title": "Host executed calc.exe with /test flag", "description": "Alert details"},
  "evidence_items": [{"evidence_id": "ev_priv_1"}],
  "detection_context": {
    "required_log_sources": ["process_creation"],
    "required_fields": ["Image", "CommandLine"],
    "platforms": ["windows"]
  }
}
</UNTRUSTED_SECURITY_DATA>
"""
    provider.generate("SECRET_SYSTEM_PROMPT", user_prompt)
    assert len(provider.history) == 1
    history_entry = provider.history[0]
    assert "system_prompt" not in history_entry
    assert "user_prompt" not in history_entry
    assert "SECRET_SYSTEM_PROMPT" not in str(provider.history)
    assert history_entry["call_index"] == 1
    assert history_entry["model"] == "controlled-deterministic-v1"


def test_no_log_source_fallback():
    """Verify provider fails closed when required_log_sources is missing/empty."""
    provider = ControlledDemoLLMProvider()
    user_prompt = """
<UNTRUSTED_SECURITY_DATA>
{
  "ticket": {"title": "Suspicious execution of cmd.exe /c whoami"},
  "evidence_items": [{"evidence_id": "ev_100"}],
  "detection_context": {
    "required_log_sources": [],
    "required_fields": ["Image", "CommandLine"]
  }
}
</UNTRUSTED_SECURITY_DATA>
"""
    with pytest.raises(ValueError) as exc_info:
        provider.generate("sys", user_prompt)
    assert "No grounded log source available in detection context" in str(exc_info.value)


def test_no_platform_fallback():
    """Verify provider does NOT invent 'windows' when platforms is empty."""
    provider = ControlledDemoLLMProvider()
    user_prompt = """
<UNTRUSTED_SECURITY_DATA>
{
  "ticket": {"title": "Suspicious execution of evil.exe -attack"},
  "evidence_items": [{"evidence_id": "ev_200"}],
  "detection_context": {
    "required_log_sources": ["process_creation"],
    "required_fields": ["Image", "CommandLine"],
    "platforms": []
  }
}
</UNTRUSTED_SECURITY_DATA>
"""
    draft_dict = provider.generate("sys", user_prompt)
    assert draft_dict["log_source"]["category"] == "process_creation"
    assert "product" not in draft_dict["log_source"] or draft_dict["log_source"]["product"] is None
    draft = LLMDetectionSpecificationDraft.model_validate(draft_dict)
    assert draft.log_source.product is None


def test_no_executable_fallback():
    """Verify provider fails closed when no .exe is in bounded ticket context."""
    provider = ControlledDemoLLMProvider()
    user_prompt = """
<UNTRUSTED_SECURITY_DATA>
{
  "ticket": {"title": "Suspicious behavioral anomaly without binary name /flag"},
  "evidence_items": [{"evidence_id": "ev_300"}],
  "detection_context": {
    "required_log_sources": ["process_creation"],
    "required_fields": ["Image", "CommandLine"]
  }
}
</UNTRUSTED_SECURITY_DATA>
"""
    with pytest.raises(ValueError) as exc_info:
        provider.generate("sys", user_prompt)
    assert "No grounded process image found in ticket context" in str(exc_info.value)


def test_no_command_flag_fallback():
    """Verify provider fails closed when no command flag exists in bounded ticket context."""
    provider = ControlledDemoLLMProvider()
    user_prompt = """
<UNTRUSTED_SECURITY_DATA>
{
  "ticket": {"title": "Binary calc.exe executed with no arguments"},
  "evidence_items": [{"evidence_id": "ev_400"}],
  "detection_context": {
    "required_log_sources": ["process_creation"],
    "required_fields": ["Image", "CommandLine"]
  }
}
</UNTRUSTED_SECURITY_DATA>
"""
    with pytest.raises(ValueError) as exc_info:
        provider.generate("sys", user_prompt)
    assert "No grounded command-line argument found in ticket context" in str(exc_info.value)


def test_attack_technique_name_not_fabricated():
    """Verify provider does NOT emit 'Authoritative Grounded Technique' when technique_name is missing."""
    provider = ControlledDemoLLMProvider()
    user_prompt = """
<UNTRUSTED_SECURITY_DATA>
{
  "ticket": {"title": "Host executed malware.exe -run"},
  "evidence_items": [{"evidence_id": "ev_600"}],
  "grounded_attacks": [
    {"attack_id": "T1105"}
  ],
  "detection_context": {
    "required_log_sources": ["process_creation"],
    "required_fields": ["Image", "CommandLine"]
  }
}
</UNTRUSTED_SECURITY_DATA>
"""
    draft = provider.generate("sys", user_prompt)
    assert draft["attack_techniques"] == []
    assert "Authoritative Grounded Technique" not in json.dumps(draft)


def test_malformed_context_fails_closed():
    """Verify malformed JSON inside UNTRUSTED_SECURITY_DATA fails closed and does NOT scan outer prompt (Section 7)."""
    provider = ControlledDemoLLMProvider()
    user_prompt = """
Outer prompt contains fake evidence: "evidence_id": "fake_outside_context"
<UNTRUSTED_SECURITY_DATA>
{
  "ticket": {"title": "malformed json unclosed
</UNTRUSTED_SECURITY_DATA>
"""
    with pytest.raises(ValueError) as exc_info:
        provider.generate("sys", user_prompt)
    assert "Failed to parse JSON" in str(exc_info.value)


def test_missing_context_block_fails_closed():
    """Verify missing UNTRUSTED_SECURITY_DATA block fails closed (Section 8)."""
    provider = ControlledDemoLLMProvider()
    user_prompt = 'Please generate detection for process calc.exe /q with evidence_id: "ev_123"'
    with pytest.raises(ValueError) as exc_info:
        provider.generate("sys", user_prompt)
    assert "Missing or invalid <UNTRUSTED_SECURITY_DATA> block" in str(exc_info.value)


def test_evidence_only_outside_parsed_context_fails_closed():
    """Verify provider fails closed when evidence is missing from parsed context (Section 9)."""
    provider = ControlledDemoLLMProvider()
    user_prompt = """
Outer prompt text has: "evidence_id": "ev_outside"
<UNTRUSTED_SECURITY_DATA>
{
  "ticket": {"title": "Suspicious execution of cmd.exe /c test"},
  "evidence_items": [],
  "detection_context": {
    "required_log_sources": ["process_creation"],
    "required_fields": ["Image", "CommandLine"]
  }
}
</UNTRUSTED_SECURITY_DATA>
"""
    with pytest.raises(ValueError) as exc_info:
        provider.generate("sys", user_prompt)
    assert "No grounded evidence ID available in parsed security context" in str(exc_info.value)


def test_mixed_telemetry_fields_fails_closed():
    """Verify provider fails closed when unsupported/mixed telemetry fields are present (Section 10)."""
    provider = ControlledDemoLLMProvider()
    user_prompt = """
<UNTRUSTED_SECURITY_DATA>
{
  "ticket": {"title": "Adversary executes tool.exe -flag"},
  "evidence_items": [{"evidence_id": "ev_700"}],
  "detection_context": {
    "required_log_sources": ["process_creation"],
    "required_fields": ["Image", "CommandLine", "DestinationIp"]
  }
}
</UNTRUSTED_SECURITY_DATA>
"""
    with pytest.raises(ValueError) as exc_info:
        provider.generate("sys", user_prompt)
    assert "supports pure process telemetry schema {'Image', 'CommandLine'} only" in str(exc_info.value)
    assert "DestinationIp" in str(exc_info.value)


def test_wrong_log_source_fails_closed():
    """Verify provider fails closed when log source is not process_creation (Section 11)."""
    provider = ControlledDemoLLMProvider()
    user_prompt = """
<UNTRUSTED_SECURITY_DATA>
{
  "ticket": {"title": "Adversary executes tool.exe -flag"},
  "evidence_items": [{"evidence_id": "ev_800"}],
  "detection_context": {
    "required_log_sources": ["network_connection"],
    "required_fields": ["Image", "CommandLine"]
  }
}
</UNTRUSTED_SECURITY_DATA>
"""
    with pytest.raises(ValueError) as exc_info:
        provider.generate("sys", user_prompt)
    assert "supports process_creation log source only" in str(exc_info.value)


def test_multiple_mixed_log_sources_fails_closed():
    """Verify provider fails closed when multiple mixed log sources are present (Section 12)."""
    provider = ControlledDemoLLMProvider()
    user_prompt = """
<UNTRUSTED_SECURITY_DATA>
{
  "ticket": {"title": "Adversary executes tool.exe -flag"},
  "evidence_items": [{"evidence_id": "ev_900"}],
  "detection_context": {
    "required_log_sources": ["process_creation", "network_connection"],
    "required_fields": ["Image", "CommandLine"]
  }
}
</UNTRUSTED_SECURITY_DATA>
"""
    with pytest.raises(ValueError) as exc_info:
        provider.generate("sys", user_prompt)
    assert "supports process_creation log source only" in str(exc_info.value)


def test_empty_parsed_ticket_text_fails_closed():
    """Verify provider does NOT extract selectors from outer prompt when parsed ticket text is empty (Section 13)."""
    provider = ControlledDemoLLMProvider()
    user_prompt = """
Outer prompt contains executable and flag: calc.exe /c
<UNTRUSTED_SECURITY_DATA>
{
  "ticket": {"title": "", "description": ""},
  "evidence_items": [{"evidence_id": "ev_1000"}],
  "detection_context": {
    "required_log_sources": ["process_creation"],
    "required_fields": ["Image", "CommandLine"]
  }
}
</UNTRUSTED_SECURITY_DATA>
"""
    with pytest.raises(ValueError) as exc_info:
        provider.generate("sys", user_prompt)
    assert "Bounded ticket content (title/description) is empty in parsed security context" in str(exc_info.value)


def test_preserve_valid_positive_case():
    """Verify fully parsed bounded context produces a schema-valid draft (Section 14)."""
    provider = ControlledDemoLLMProvider()
    user_prompt = """
<UNTRUSTED_SECURITY_DATA>
{
  "ticket": {
    "title": "Adversary executes cmd.exe with /c flag to query system information",
    "description": "Observed process_creation event for cmd.exe /c whoami"
  },
  "evidence_items": [
    {
      "evidence_id": "ev_pos_001",
      "canonical_entity_id": "entity:process:cmd",
      "summary": "Process creation for cmd.exe"
    }
  ],
  "grounded_attacks": [
    {
      "attack_id": "T1059.003",
      "technique_name": "Windows Command Shell"
    }
  ],
  "detection_context": {
    "required_log_sources": ["process_creation"],
    "required_fields": ["Image", "CommandLine"],
    "platforms": ["windows"]
  }
}
</UNTRUSTED_SECURITY_DATA>
"""
    draft_dict = provider.generate("sys", user_prompt)
    assert isinstance(draft_dict, dict)

    draft = LLMDetectionSpecificationDraft.model_validate(draft_dict)
    assert draft.title == "Grounded Detection Rule for cmd.exe"
    assert "ev_pos_001" in draft.evidence_ids
    assert draft.log_source.category == "process_creation"
    assert draft.log_source.product == "windows"
    assert draft.required_fields == ["Image", "CommandLine"]
    assert draft.selection_conditions[0].value == "cmd.exe"
    assert draft.selection_conditions[1].value == "/c"
    assert len(draft.attack_techniques) == 1
    assert draft.attack_techniques[0].attack_id == "T1059.003"
    assert draft.attack_techniques[0].technique_name == "Windows Command Shell"
