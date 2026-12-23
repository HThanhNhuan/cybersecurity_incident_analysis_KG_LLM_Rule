"""Scientific validity and grounding tests for APP-3.6B Controlled Provider & Ablation.

Asserts:
1. Controlled provider has no hardcoded PowerShell / Scheduled Task fallback.
2. Controlled provider has no fabricated evidence ID fallback.
3. Controlled provider model identifier is not an external model fallback.
4. Failed LLM-disabled trace has provider_mode == "NOT_AVAILABLE".
5. KG candidate increase with zero KG-only final evidence is described accurately.
6. Prior Method D finding is separated from APP-3.6B experiment claims.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import pytest
from sqlalchemy.orm import Session

from backend.application.integration import ResearchRuntimeFactory
from backend.application.research_trace import AblationRunner, ResearchTraceBuilder
from backend.application.services import GenerationWorkflowService
from backend.persistence.models import SecurityTicketRecord
from backend.persistence.repositories import SecurityTicketRepository
from scripts.security_event_adapter import SimulatorEvent, adapt_event_to_ticket_request
from tests.integration.conftest import ControlledTestLLMProvider


def test_controlled_provider_no_powershell_scheduled_task_fallback():
    """Verify controlled provider fails explicitly when required field values are absent."""
    provider = ControlledTestLLMProvider()

    # Prompt with evidence ID but no executable
    prompt_no_image = (
        '{"evidence_id": "ev_test_123"}\n'
        '<UNTRUSTED_SECURITY_DATA>\n'
        '{"evidence_items": [{"evidence_id": "ev_test_123"}], '
        '"detection_context": {"required_log_sources": ["process_creation"], "platforms": ["windows"]}, '
        '"ticket": {"title": "Generic Alert", "description": "Suspicious activity with no binary"}}\n'
        '</UNTRUSTED_SECURITY_DATA>'
    )
    with pytest.raises(ValueError, match="Required selection field 'Image' cannot be grounded"):
        provider.generate(system_prompt="sys", user_prompt=prompt_no_image)

    # Prompt with executable but no command line
    prompt_no_cmd = (
        '{"evidence_id": "ev_test_123"}\n'
        '<UNTRUSTED_SECURITY_DATA>\n'
        '{"evidence_items": [{"evidence_id": "ev_test_123"}], '
        '"detection_context": {"required_log_sources": ["process_creation"], "platforms": ["windows"]}, '
        '"ticket": {"title": "Calc Alert", "description": "image=calc.exe without args"}}\n'
        '</UNTRUSTED_SECURITY_DATA>'
    )
    with pytest.raises(ValueError, match="Required selection field 'CommandLine' cannot be grounded"):
        provider.generate(system_prompt="sys", user_prompt=prompt_no_cmd)


def test_controlled_provider_no_fabricated_evidence_id_fallback():
    """Verify controlled provider fails explicitly when no evidence ID is grounded in context."""
    provider = ControlledTestLLMProvider()

    prompt_no_eid = (
        '<UNTRUSTED_SECURITY_DATA>\n'
        '{"evidence_items": [], '
        '"ticket": {"title": "Alert", "description": "image=whoami.exe command_line=\\"whoami.exe /all\\""}}\n'
        '</UNTRUSTED_SECURITY_DATA>'
    )
    with pytest.raises(ValueError, match="No grounded evidence ID found in context prompt"):
        provider.generate(system_prompt="sys", user_prompt=prompt_no_eid)


def test_controlled_provider_model_identifier_not_external_fallback(
    test_db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
):
    """Verify controlled provider model identifier is never mislabeled as an OpenAI model."""
    monkeypatch.setenv("OPENAI_MODEL", "gpt-6-luna-fabricated")
    provider = ControlledTestLLMProvider()
    assert provider.model is None

    repo_root = ResearchRuntimeFactory.resolve_repo_root()
    fixture_path = repo_root / "scripts" / "fixtures" / "security_events" / "case_01_powershell_encoded.json"

    with open(fixture_path, "r", encoding="utf-8") as f:
        event_dict = json.load(f)

    sim_event = SimulatorEvent.from_dict(event_dict)
    ticket_req = adapt_event_to_ticket_request(sim_event, ticket_id="TICKET-MODEL-CHECK-001")

    ticket_repo = SecurityTicketRepository(test_db_session)
    ticket_rec = SecurityTicketRecord(
        id="ticket-uuid-model-check-001",
        ticket_id=ticket_req["ticket_id"],
        title=ticket_req["title"],
        severity=ticket_req["severity"],
        status="INGESTED",
        raw_content=ticket_req["raw_content"],
        raw_hash=hashlib.sha256(ticket_req["raw_content"].encode("utf-8")).hexdigest(),
        observables=[],
        quality_gate_result={},
    )
    ticket_repo.save(ticket_rec)

    runtime = ResearchRuntimeFactory.get_research_runtime()
    workflow = GenerationWorkflowService(
        session=test_db_session,
        retriever=runtime.retriever,
        graph_service=runtime.graph_service,
        grounding_adapter=runtime.grounding_adapter,
        llm_provider=provider,
    )
    gen_dto, _ = workflow.run_generation(ticket_id=ticket_req["ticket_id"], mode="LIVE_GENERATION")
    assert gen_dto.status == "COMPLETED"

    builder = ResearchTraceBuilder(test_db_session)
    trace = builder.build_trace(gen_dto.id)

    assert trace.llm_draft.provider_mode == "CONTROLLED_TEST_PROVIDER"
    assert trace.llm_draft.model_identifier is None
    assert trace.llm_draft.model_identifier != "gpt-6-luna-fabricated"
    assert trace.llm_draft.model_identifier != "gpt-4o-mini"


def test_failed_llm_disabled_trace_has_not_available_provider_mode(test_db_session: Session):
    """Verify failed trace when LLM is disabled has provider_mode == 'NOT_AVAILABLE'."""
    repo_root = ResearchRuntimeFactory.resolve_repo_root()
    fixture_path = repo_root / "scripts" / "fixtures" / "security_events" / "case_01_powershell_encoded.json"

    with open(fixture_path, "r", encoding="utf-8") as f:
        event_dict = json.load(f)

    sim_event = SimulatorEvent.from_dict(event_dict)
    ticket_req = adapt_event_to_ticket_request(sim_event, ticket_id="TICKET-FAIL-NOTAVAIL-001")

    ticket_repo = SecurityTicketRepository(test_db_session)
    ticket_rec = SecurityTicketRecord(
        id="ticket-uuid-fail-notavail-001",
        ticket_id=ticket_req["ticket_id"],
        title=ticket_req["title"],
        severity=ticket_req["severity"],
        status="INGESTED",
        raw_content=ticket_req["raw_content"],
        raw_hash=hashlib.sha256(ticket_req["raw_content"].encode("utf-8")).hexdigest(),
        observables=[],
        quality_gate_result={},
    )
    ticket_repo.save(ticket_rec)

    runtime = ResearchRuntimeFactory.get_research_runtime()
    workflow = GenerationWorkflowService(
        session=test_db_session,
        retriever=runtime.retriever,
        graph_service=runtime.graph_service,
        grounding_adapter=runtime.grounding_adapter,
        llm_provider=None,
    )
    run_dto, _ = workflow.run_generation(ticket_id=ticket_req["ticket_id"], mode="LIVE_GENERATION")
    assert run_dto.status == "FAILED"

    builder = ResearchTraceBuilder(test_db_session)
    trace = builder.build_trace(run_dto.id)

    assert trace.llm_draft.provider_class == "None"
    assert trace.llm_draft.provider_mode == "NOT_AVAILABLE"
    assert trace.llm_draft.model_identifier is None


def test_ablation_claims_separation_and_zero_kg_only_description(
    test_db_session: Session,
    controlled_test_llm_provider: ControlledTestLLMProvider,
):
    """Verify Method D finding separation, APP-3.6B claim wording, and zero KG-only evidence terminology."""
    repo_root = ResearchRuntimeFactory.resolve_repo_root()
    fixture_path = repo_root / "scripts" / "fixtures" / "security_events" / "case_01_powershell_encoded.json"

    with open(fixture_path, "r", encoding="utf-8") as f:
        event_dict = json.load(f)

    sim_event = SimulatorEvent.from_dict(event_dict)
    ticket_req = adapt_event_to_ticket_request(sim_event, ticket_id="TICKET-VALIDITY-CLAIMS-001")

    ticket_repo = SecurityTicketRepository(test_db_session)
    ticket_rec = SecurityTicketRecord(
        id="ticket-uuid-validity-claims-001",
        ticket_id=ticket_req["ticket_id"],
        title=ticket_req["title"],
        severity=ticket_req["severity"],
        status="INGESTED",
        raw_content=ticket_req["raw_content"],
        raw_hash=hashlib.sha256(ticket_req["raw_content"].encode("utf-8")).hexdigest(),
        observables=[],
        quality_gate_result={},
    )
    ticket_repo.save(ticket_rec)

    runner = AblationRunner(
        session=test_db_session,
        llm_provider=controlled_test_llm_provider,
    )
    comparison = runner.run_ablation(ticket_rec, experiment_id="EXP-VALIDITY-CLAIMS")

    diff = comparison.evidence_difference
    assert diff["kg_only_fusion_evidence_count"] == 0
    assert diff["delta_kg_candidates"] > 0

    # 1. Zero KG-only survivor terminology
    assert (
        "KG expansion added relational candidates, but no KG-only evidence survived final fusion selection."
        in comparison.scientific_claims_supported
    )
    for claim in comparison.scientific_claims_supported:
        assert "kg improved final evidence" not in claim.lower()

    # 2. Separated Method D prior research finding
    assert (
        "Prior frozen research finding (Method D): Method D preserved aggregate flat-retrieval quality on the 10-query reference set."
        in comparison.scientific_claims_supported
    )

    # 3. Exact APP-3.6B experiment claim
    assert (
        "Under controlled same-input execution, KG_ASSISTED introduced additional relational candidates and traversal paths while the upstream flat retrieval result set remained unchanged by experimental design."
        in comparison.scientific_claims_supported
    )

    # 4. Rejected claim for holdout / relevance labels
    assert (
        "No retrieval-quality or detection-accuracy improvement is inferred from APP-3.6B because the synthetic live inputs do not provide independent relevance/holdout labels."
        in comparison.scientific_claims_rejected
    )


def test_controlled_provider_no_special_handling_for_enc_or_create():
    """Verify provider uses generic deterministic policy without special-casing -enc or /create."""
    provider = ControlledTestLLMProvider()

    # Case where -enc is present, but another flag appears first
    prompt_with_custom_first = (
        '{"evidence_id": "ev_test_123"}\n'
        '<UNTRUSTED_SECURITY_DATA>\n'
        '{"evidence_items": [{"evidence_id": "ev_test_123"}], '
        '"detection_context": {"required_log_sources": ["process_creation"], "platforms": ["windows"]}, '
        '"ticket": {"title": "Generic Alert", "description": "image=powershell.exe command_line=\\"powershell.exe -custom_flag -enc foo\\""}}\n'
        '</UNTRUSTED_SECURITY_DATA>'
    )
    draft1 = provider.generate(system_prompt="sys", user_prompt=prompt_with_custom_first)
    sel_cmd1 = next(s for s in draft1["selection_conditions"] if s["field"] == "CommandLine")
    assert sel_cmd1["value"] == "-custom_flag", "Must pick first flag (-custom_flag), not special-case -enc"

    # Case where /create is present, but another switch appears first
    prompt_with_query_first = (
        '{"evidence_id": "ev_test_123"}\n'
        '<UNTRUSTED_SECURITY_DATA>\n'
        '{"evidence_items": [{"evidence_id": "ev_test_123"}], '
        '"detection_context": {"required_log_sources": ["process_creation"], "platforms": ["windows"]}, '
        '"ticket": {"title": "Generic Alert", "description": "image=schtasks.exe command_line=\\"schtasks.exe /query /create foo\\""}}\n'
        '</UNTRUSTED_SECURITY_DATA>'
    )
    draft2 = provider.generate(system_prompt="sys", user_prompt=prompt_with_query_first)
    sel_cmd2 = next(s for s in draft2["selection_conditions"] if s["field"] == "CommandLine")
    assert sel_cmd2["value"] == "/query", "Must pick first switch (/query), not special-case /create"


def test_controlled_provider_empty_required_log_sources_fails_explicitly():
    """Verify provider raises ValueError when required_log_sources is empty or missing."""
    provider = ControlledTestLLMProvider()

    # Empty required_log_sources list
    prompt_empty_logs = (
        '{"evidence_id": "ev_test_123"}\n'
        '<UNTRUSTED_SECURITY_DATA>\n'
        '{"evidence_items": [{"evidence_id": "ev_test_123"}], '
        '"detection_context": {"required_log_sources": [], "platforms": ["windows"]}, '
        '"ticket": {"title": "Generic Alert", "description": "image=powershell.exe command_line=\\"powershell.exe -enc\\""}}\n'
        '</UNTRUSTED_SECURITY_DATA>'
    )
    with pytest.raises(ValueError, match="Missing or empty 'required_log_sources'"):
        provider.generate(system_prompt="sys", user_prompt=prompt_empty_logs)

    # Missing detection_context log sources
    prompt_missing_logs = (
        '{"evidence_id": "ev_test_123"}\n'
        '<UNTRUSTED_SECURITY_DATA>\n'
        '{"evidence_items": [{"evidence_id": "ev_test_123"}], '
        '"detection_context": {}, '
        '"ticket": {"title": "Generic Alert", "description": "image=powershell.exe command_line=\\"powershell.exe -enc\\""}}\n'
        '</UNTRUSTED_SECURITY_DATA>'
    )
    with pytest.raises(ValueError, match="Missing or empty 'required_log_sources'"):
        provider.generate(system_prompt="sys", user_prompt=prompt_missing_logs)


def test_documentation_example_matches_current_provider_semantics():
    """Verify documentation trace example reflects Grounded Detection Rule for powershell.exe."""
    repo_root = ResearchRuntimeFactory.resolve_repo_root()
    doc_path = repo_root / "docs" / "architecture" / "RESEARCH_INTEGRATION_TRACE_AND_ABLATION.md"
    assert doc_path.exists()

    content = doc_path.read_text(encoding="utf-8")
    assert '"draft_title": "Grounded Detection Rule for powershell.exe"' in content
    assert '"sigma_title": "Grounded Detection Rule for powershell.exe"' in content
    assert "Controlled Encoded PowerShell Execution Rule" not in content


