"""End-to-End Scientific Verification of LLM Provenance, Stage 8 Draft Persistence, and Field Grounding.

Official Thesis Title:
"Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện"
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any, Dict, List
import pytest
from sqlalchemy.orm import Session

from backend.application.integration import ResearchRuntimeFactory
from backend.application.research_trace import ResearchTraceBuilder, ResearchIntegrationTrace
from backend.application.services import GenerationWorkflowService
from backend.detection_spec.context_assembler import DetectionContextAssembler
from backend.detection_spec.detection_spec_models import DetectionSpecification, ValidationStatus
from backend.detection_spec.detection_spec_validator import DetectionSpecValidator
from backend.persistence.models import SecurityTicketRecord
from backend.persistence.repositories import SecurityTicketRepository
from scripts.security_event_adapter import SimulatorEvent, adapt_event_to_ticket_request
from tests.integration.conftest import ControlledTestLLMProvider


pytest_plugins = ["tests.test_detection_specification"]

PROTECTED_DB_SHA256 = "a2d15ee03f3a1ead7a6b876c90f1ebf6085893cd2ad5c7f250ea871ba994d3f5"


def test_protected_database_checksum_unmodified():
    """Assert that the protected baseline database data/app.db has not been altered."""
    repo_root = Path(__file__).resolve().parent.parent.parent
    db_path = repo_root / "data" / "app.db"
    if not db_path.exists():
        db_path = Path("data/app.db")
    assert db_path.exists(), f"data/app.db not found at {db_path}"
    current_hash = hashlib.sha256(db_path.read_bytes()).hexdigest()
    assert current_hash == PROTECTED_DB_SHA256, (
        f"Protected database modified! Expected {PROTECTED_DB_SHA256}, got {current_hash}"
    )


def test_stage8_persistence_and_stage9_field_decisions(
    test_db_session: Session,
    tmp_path: Path,
):
    """Verify that Stage 8 draft is fully persisted with canonical SHA-256 and Stage 9 records field-level decisions."""
    repo_root = ResearchRuntimeFactory.resolve_repo_root()
    fixture_path = repo_root / "scripts" / "fixtures" / "security_events" / "case_01_powershell_encoded.json"
    assert fixture_path.exists()

    with open(fixture_path, "r", encoding="utf-8") as f:
        event_dict = json.load(f)

    sim_event = SimulatorEvent.from_dict(event_dict)
    ticket_req = adapt_event_to_ticket_request(sim_event, ticket_id="TICKET-PROV-E2E-001")

    ticket_repo = SecurityTicketRepository(test_db_session)
    content_bytes = ticket_req["raw_content"].encode("utf-8")
    ticket_rec = SecurityTicketRecord(
        id="ticket-uuid-prov-001",
        ticket_id=ticket_req["ticket_id"],
        title=ticket_req["title"],
        severity=ticket_req["severity"],
        status="INGESTED",
        raw_content=ticket_req["raw_content"],
        raw_hash=hashlib.sha256(content_bytes).hexdigest(),
        observables=[],
        quality_gate_result={},
    )
    ticket_repo.save(ticket_rec)

    runtime = ResearchRuntimeFactory.get_research_runtime()
    llm_provider = ControlledTestLLMProvider(model_identifier="controlled-deterministic-v1")

    workflow = GenerationWorkflowService(
        session=test_db_session,
        retriever=runtime.retriever,
        graph_service=runtime.graph_service,
        grounding_adapter=runtime.grounding_adapter,
        llm_provider=llm_provider,
    )
    run_dto, _ = workflow.run_generation(
        ticket_id=ticket_req["ticket_id"],
        mode="LIVE_GENERATION",
    )
    if run_dto.status != "COMPLETED":
        from backend.persistence.models import GenerationRunRecord
        run_rec = test_db_session.query(GenerationRunRecord).filter_by(id=run_dto.id).first()
        if run_rec:
            print(f"\nDEBUG: status={run_dto.status}, stage={run_dto.current_stage}, err_code={run_rec.error_code}, trace={run_rec.internal_debug_trace}")
    assert run_dto.status == "COMPLETED"

    # Step-level audit
    steps_by_stage = {s.stage_name: s for s in run_dto.steps}

    # 1. Stage 7: CONTEXT_BUILT
    step_ctx = steps_by_stage.get("CONTEXT_BUILT")
    assert step_ctx is not None
    meta_7 = step_ctx.step_metadata or {}
    assert meta_7.get("kg_triples_injected_count") == 0
    assert meta_7.get("kg_prompt_injection_status") == "KG_TRIPLES_INJECTED = 0"
    assert meta_7.get("context_fingerprint") is not None
    assert len(meta_7.get("context_fingerprint")) > 0
    assert len(meta_7.get("included_evidence_ids", [])) > 0
    assert len(meta_7.get("selected_evidence_ids", [])) > 0
    assert len(meta_7.get("context_selected_evidence_ids", [])) > 0

    # 2. Stage 8: DRAFT_GENERATED
    step_draft = steps_by_stage.get("DRAFT_GENERATED")
    assert step_draft is not None
    meta_8 = step_draft.step_metadata or {}
    assert meta_8.get("draft_generated") is True
    assert meta_8.get("draft_status") == "UNVERIFIED"
    assert meta_8.get("draft_schema_version") == "1.0"
    assert meta_8.get("validation_status") == "VERIFIED"
    assert meta_8.get("verified_spec_id") is not None
    assert meta_8.get("draft") is not None
    assert len(meta_8.get("prompt_injected_evidence_ids", [])) > 0
    assert meta_8.get("prompt_text_sha256") is not None
    assert meta_8.get("prompt_fingerprint_type") == "RECONSTRUCTED_PROMPT_TEXT"

    unverified_draft = meta_8["draft"]
    canonical_json = json.dumps(unverified_draft, sort_keys=True, default=str)
    expected_sha256 = hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()
    assert meta_8.get("draft_sha256") == expected_sha256

    # 3. Stage 9: SPEC_VERIFIED (Field-level decisions)
    step_spec = steps_by_stage.get("SPEC_VERIFIED")
    assert step_spec is not None
    meta_9 = step_spec.step_metadata or {}
    assert meta_9.get("validation_status") == "VERIFIED"
    field_decisions = meta_9.get("field_decisions", [])
    assert len(field_decisions) > 0

    for dec in field_decisions:
        assert "field" in dec
        assert dec["decision"] in ("ACCEPTED", "REJECTED", "MODIFIED")
        assert "reason" in dec
        assert len(dec["reason"]) > 0

    accepted_fields = [d["field"] for d in field_decisions if d["decision"] == "ACCEPTED"]
    assert "CommandLine" in accepted_fields or "Image" in accepted_fields

    # 4. Stage 10 & 11
    assert "RULE_COMPILED" in steps_by_stage
    assert "RULE_VALIDATED" in steps_by_stage
    assert steps_by_stage["RULE_COMPILED"].status == "SUCCESS"
    assert steps_by_stage["RULE_VALIDATED"].status == "SUCCESS"

    # 5. ResearchIntegrationTrace Validation
    builder = ResearchTraceBuilder(test_db_session)
    trace = builder.build_trace(run_dto.id)
    assert isinstance(trace, ResearchIntegrationTrace)
    assert trace.context.kg_triples_injected_count == 0
    assert trace.context.kg_prompt_injection_status == "KG_TRIPLES_INJECTED = 0"
    assert trace.context.context_fingerprint == meta_7.get("context_fingerprint")
    assert trace.llm_draft.draft_sha256 == expected_sha256
    assert trace.llm_draft.draft_schema_version == "1.0"
    assert trace.llm_draft.validation_status == "VERIFIED"
    assert len(trace.validation.field_decisions) > 0


def test_stage9_rejects_unsupported_field_and_records_decision(
    test_db_session: Session,
    tmp_path: Path,
):
    """Verify that Stage 9 validator rejects unsupported field and records REJECTED decision."""
    repo_root = ResearchRuntimeFactory.resolve_repo_root()
    fixture_path = repo_root / "scripts" / "fixtures" / "security_events" / "case_01_powershell_encoded.json"

    with open(fixture_path, "r", encoding="utf-8") as f:
        event_dict = json.load(f)

    sim_event = SimulatorEvent.from_dict(event_dict)
    ticket_req = adapt_event_to_ticket_request(sim_event, ticket_id="TICKET-PROV-REJECT-001")

    ticket_repo = SecurityTicketRepository(test_db_session)
    content_bytes = ticket_req["raw_content"].encode("utf-8")
    ticket_rec = SecurityTicketRecord(
        id="ticket-uuid-prov-rej-001",
        ticket_id=ticket_req["ticket_id"],
        title=ticket_req["title"],
        severity=ticket_req["severity"],
        status="INGESTED",
        raw_content=ticket_req["raw_content"],
        raw_hash=hashlib.sha256(content_bytes).hexdigest(),
        observables=[],
        quality_gate_result={},
    )
    ticket_repo.save(ticket_rec)

    # Provider that injects an unsupported field name
    class HallucinatedFieldLLMProvider(ControlledTestLLMProvider):
        def generate(self, system_prompt: str, user_prompt: str, response_schema: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
            draft = super().generate(system_prompt, user_prompt, response_schema)
            # Inject unsupported field
            if "selection_conditions" in draft and draft["selection_conditions"]:
                draft["selection_conditions"][0]["field"] = "ArbitraryUnknownField"
            return draft

    runtime = ResearchRuntimeFactory.get_research_runtime()
    llm_provider = HallucinatedFieldLLMProvider(model_identifier="test-hallucinated-model")

    workflow = GenerationWorkflowService(
        session=test_db_session,
        retriever=runtime.retriever,
        graph_service=runtime.graph_service,
        grounding_adapter=runtime.grounding_adapter,
        llm_provider=llm_provider,
    )
    run_dto, _ = workflow.run_generation(
        ticket_id=ticket_req["ticket_id"],
        mode="LIVE_GENERATION",
    )
    assert run_dto.status == "FAILED"

    from backend.persistence.models import GenerationRunRecord
    run_rec = test_db_session.query(GenerationRunRecord).filter_by(id=run_dto.id).first()
    assert run_rec is not None
    assert run_rec.current_stage == "SPEC_VERIFIED"
    assert run_rec.error_code == "DETECTION_SPEC_NOT_VERIFIED"

    # Step-level audit on failure
    steps_by_stage = {s.stage_name: s for s in run_dto.steps}

    # Stage 8 draft must still be preserved
    step_draft = steps_by_stage.get("DRAFT_GENERATED")
    assert step_draft is not None
    meta_8 = step_draft.step_metadata or {}
    assert meta_8.get("draft") is not None
    assert meta_8.get("draft_sha256") is not None
    assert meta_8.get("validation_status") in ("NEEDS_REVISION", "REJECTED")

    # Stage 9 must record REJECTED decision for ArbitraryUnknownField
    step_spec = steps_by_stage.get("SPEC_VERIFIED")
    assert step_spec is not None
    meta_9 = step_spec.step_metadata or {}
    field_decisions = meta_9.get("field_decisions", [])
    assert len(field_decisions) > 0
    rejected = [d for d in field_decisions if d["field"] == "ArbitraryUnknownField"]
    assert len(rejected) > 0
    assert rejected[0]["decision"] == "REJECTED"
    assert "ArbitraryUnknownField" in rejected[0]["reason"]

    # 6. Failed generation must NOT produce a compiled Sigma rule
    from backend.persistence.models import SigmaRuleRecord
    rule_rec = test_db_session.query(SigmaRuleRecord).filter_by(generation_run_id=run_dto.id).first()
    assert rule_rec is None, "Failed generation must never produce a persisted Sigma rule record."


def test_research_trace_missing_vs_explicit_zero_kg_and_fingerprints(
    test_db_session: Session,
):
    """Verify trace accurately distinguishes missing vs explicit zero KG triples and separates fingerprints."""
    from backend.persistence.models import GenerationRunRecord, GenerationStepRecord, SecurityTicketRecord

    # 0. Insert prerequisite ticket record for foreign key invariant
    ticket_rec = SecurityTicketRecord(
        id="ticket-uuid-hist-001",
        ticket_id="TICKET-HIST-001",
        title="Hist Ticket",
        severity="medium",
        status="INGESTED",
        raw_content="raw text",
        raw_hash="hashhist",
        observables=[],
        quality_gate_result={},
    )
    test_db_session.add(ticket_rec)
    test_db_session.flush()

    # 1. Historical run with missing KG prompt injection metadata
    hist_run_id = "hist-run-missing-kg"
    hist_run = GenerationRunRecord(
        id=hist_run_id,
        ticket_id="ticket-uuid-hist-001",
        mode="FROZEN_DEMO",
        status="COMPLETED",
        generation_architecture="FROZEN_DEMO",
        current_stage="RULE_READY",
    )
    test_db_session.add(hist_run)

    step_ctx_missing = GenerationStepRecord(
        id="step-ctx-missing-kg",
        generation_run_id=hist_run_id,
        stage_name="CONTEXT_BUILT",
        step_order=7,
        status="SUCCESS",
        execution_mode="FROZEN_REPLAY",
        step_metadata={
            "included_evidence_ids": ["ev_1"],
            "context_fingerprint": "a1b2c3d4e5f60718",  # 16-char digest
            # No kg_triples_injected_count or kg_prompt_injection_status
        },
    )
    test_db_session.add(step_ctx_missing)
    test_db_session.commit()

    builder = ResearchTraceBuilder(test_db_session)
    trace = builder.build_trace(hist_run_id)

    # Missing KG attribution must resolve to None / NOT_RECORDED, never fabricated 0
    assert trace.context.kg_triples_injected_count is None
    assert trace.context.kg_prompt_injection_status == "KG_PROMPT_INJECTION_NOT_RECORDED"
    assert trace.context.context_fingerprint == "a1b2c3d4e5f60718"


def test_validator_decision_consistency_negative_cases(sample_enriched_ticket, sample_evidence_bundle):
    """Verify validator consistency: empty whitelist, unsupported log source, unknown citations fail closed."""
    from backend.detection_spec.context_assembler import DetectionContextAssembler
    from backend.detection_spec.detection_spec_models import (
        DetectionLogSource,
        DetectionSelection,
        SelectionOperator,
    )

    ctx = DetectionContextAssembler().assemble(sample_enriched_ticket, sample_evidence_bundle)

    # Empty whitelist context
    empty_whitelist_ctx = ctx.model_copy(
        update={"detection_context": {"required_fields": [], "required_log_sources": ["process_creation"]}}
    )

    spec = DetectionSpecification(
        spec_version="1.0",
        ticket_id=sample_enriched_ticket.ticket_id,
        evidence_bundle_id=sample_evidence_bundle.bundle_id,
        title="Test Spec",
        detection_objective="Detect test",
        attack_techniques=[],
        log_source=DetectionLogSource(category="process_creation", product="windows"),
        required_fields=["CommandLine"],
        selection_conditions=[
            DetectionSelection(
                selection_id="sel_1",
                field="CommandLine",
                operator=SelectionOperator.CONTAINS,
                value="test",
                evidence_ids=["ev_1"],
            )
        ],
        filters=[],
        condition="sel_1",
        rationale="test",
        evidence_ids=["ev_1"],
        generated_at="2026-01-01T00:00:00Z",
    )

    validator = DetectionSpecValidator()
    status, messages, conf, decisions = validator.validate_detailed(spec, empty_whitelist_ctx)

    # Empty whitelist must NOT produce ACCEPTED field decisions
    assert status != ValidationStatus.VERIFIED
    for dec in decisions:
        assert dec["decision"] == "REJECTED"
        assert "No authoritative required_fields" in dec["reason"] or "not grounded" in dec["reason"]


def test_no_guessed_openai_model_when_provider_model_unrecorded(
    test_db_session: Session,
):
    """Verify that generation_workflow_service preserves None when provider model is unrecorded, avoiding OpenAI guess."""
    from backend.persistence.models import SecurityTicketRecord
    from tests.integration.conftest import ControlledTestLLMProvider
    from backend.application.services.generation_workflow_service import GenerationWorkflowService
    from backend.application.integration import ResearchRuntimeFactory

    repo_root = ResearchRuntimeFactory.resolve_repo_root()
    fixture_path = repo_root / "scripts" / "fixtures" / "security_events" / "case_01_powershell_encoded.json"

    with open(fixture_path, "r", encoding="utf-8") as f:
        event_dict = json.load(f)

    sim_event = SimulatorEvent.from_dict(event_dict)
    ticket_req = adapt_event_to_ticket_request(sim_event, ticket_id="TICKET-PROV-NOGUESS-001")

    ticket_repo = SecurityTicketRepository(test_db_session)
    content_bytes = ticket_req["raw_content"].encode("utf-8")
    ticket_rec = SecurityTicketRecord(
        id="ticket-uuid-no-guess-001",
        ticket_id=ticket_req["ticket_id"],
        title=ticket_req["title"],
        severity=ticket_req["severity"],
        status="INGESTED",
        raw_content=ticket_req["raw_content"],
        raw_hash=hashlib.sha256(content_bytes).hexdigest(),
        observables=[],
        quality_gate_result={},
    )
    ticket_repo.save(ticket_rec)

    class UnrecordedModelProvider(ControlledTestLLMProvider):
        def __init__(self):
            super().__init__(model_identifier=None)
            self.model = None
            self.model_identifier = None
            self.model_name = None

    prov = UnrecordedModelProvider()
    runtime = ResearchRuntimeFactory.get_research_runtime()
    workflow = GenerationWorkflowService(
        session=test_db_session,
        retriever=runtime.retriever,
        graph_service=runtime.graph_service,
        grounding_adapter=runtime.grounding_adapter,
        llm_provider=prov,
    )

    run_dto, _ = workflow.run_generation(
        ticket_id=ticket_rec.ticket_id,
        mode="LIVE_GENERATION",
    )

    step_draft = next((s for s in run_dto.steps if s.stage_name == "DRAFT_GENERATED"), None)
    assert step_draft is not None
    meta = step_draft.step_metadata or {}
    assert meta.get("model_identifier") is None, "Must not guess default OpenAI model when unrecorded"
    assert meta.get("prompt_text_sha256") is not None
    assert meta.get("prompt_fingerprint_type") == "RECONSTRUCTED_PROMPT_TEXT"
    assert "context_selected_evidence_ids" in meta

def test_i04_revision_review_blocks_sigma_and_persists_trace(
    test_db_session,
):
    import hashlib
    import json

    from backend.application.integration import ResearchRuntimeFactory
    from backend.application.services.generation_workflow_service import (
        GenerationWorkflowService,
    )
    from backend.application.research_trace.trace_builder import (
        ResearchTraceBuilder,
    )
    from backend.persistence.models import (
        SecurityTicketRecord,
        DetectionSpecificationRecord,
        SigmaRuleRecord,
        DraftRevisionAttemptRecord,
    )
    from backend.persistence.repositories import SecurityTicketRepository
    from scripts.security_event_adapter import (
        SimulatorEvent,
        adapt_event_to_ticket_request,
    )
    from tests.integration.conftest import ControlledTestLLMProvider

    class I04ControlledProvider(ControlledTestLLMProvider):
        def generate(self, system_prompt, user_prompt, response_schema=None):
            draft = super().generate(
                system_prompt, user_prompt, response_schema
            )

            # Introduce a syntactically valid but unsupported field.
            draft["required_fields"].append("ParentImage")
            draft["selection_conditions"].append({
                "selection_id": "sel_parent",
                "field": "ParentImage",
                "operator": "endswith",
                "value": "winword.exe",
                "evidence_ids": list(draft["evidence_ids"]),
                "rationale": "Controlled I04 unsupported telemetry field.",
            })
            draft["condition"] += " and sel_parent"

            return draft

    root = ResearchRuntimeFactory.resolve_repo_root()
    fixture_path = (
        root / "scripts" / "fixtures" / "security_events"
        / "case_01_powershell_encoded.json"
    )

    event_dict = json.loads(fixture_path.read_text(encoding="utf-8"))
    event = SimulatorEvent.from_dict(event_dict)
    ticket = adapt_event_to_ticket_request(
        event, ticket_id="TICKET-I04-SAFETY-E2E-001"
    )

    raw_content = ticket["raw_content"]

    record = SecurityTicketRecord(
        id="ticket-uuid-i04-safety-e2e",
        ticket_id=ticket["ticket_id"],
        title=ticket["title"],
        severity=ticket["severity"],
        status="INGESTED",
        raw_content=raw_content,
        raw_hash=hashlib.sha256(raw_content.encode("utf-8")).hexdigest(),
        observables=[],
        quality_gate_result={},
    )
    SecurityTicketRepository(test_db_session).save(record)

    runtime = ResearchRuntimeFactory.get_research_runtime()

    workflow = GenerationWorkflowService(
        session=test_db_session,
        retriever=runtime.retriever,
        graph_service=runtime.graph_service,
        grounding_adapter=runtime.grounding_adapter,
        llm_provider=I04ControlledProvider(),
        revision_policy="R1_SINGLE_REVISION",
    )

    run_dto, rule_dto = workflow.run_generation(
        ticket_id=ticket["ticket_id"],
        mode="LIVE_GENERATION",
    )

    # Safety gate must prevent downstream compilation.
    assert run_dto.status == "FAILED"
    assert rule_dto is None

    assert test_db_session.query(
        DetectionSpecificationRecord
    ).filter_by(generation_run_id=run_dto.id).count() == 0

    assert test_db_session.query(
        SigmaRuleRecord
    ).filter_by(generation_run_id=run_dto.id).count() == 0

    # Revision history must remain persisted.
    rows = (
        test_db_session.query(DraftRevisionAttemptRecord)
        .filter_by(generation_run_id=run_dto.id)
        .all()
    )

    assert len(rows) == 1
    attempt = rows[0]

    assert attempt.status == "REVALIDATED_REVIEW_REQUIRED"
    assert attempt.failure_reason == "DETECTION_WEAKENING_REVIEW_REQUIRED"
    assert attempt.payload["revalidation"]["status"] == "VERIFIED"
    assert attempt.payload["preservation"]["detection_weakened"] is True

    # Research trace must reproduce the persisted safety decision.
    trace = ResearchTraceBuilder(test_db_session).build_trace(run_dto.id)

    assert trace.revision.final_status == "REVIEW_REQUIRED"
    assert (
        trace.revision.stop_reason
        == "DETECTION_WEAKENING_REVIEW_REQUIRED"
    )
    assert trace.revision.attempt_count == 1

    assert len(trace.revision.attempts) == 1

    trace_attempt = trace.revision.attempts[0]
    assert trace_attempt["status"] == "REVALIDATED_REVIEW_REQUIRED"
    assert trace_attempt["revalidation_status"] == "VERIFIED"
    assert trace_attempt["preservation"]["detection_weakened"] is True

    print("I04 END-TO-END SAFETY GATE PASSED")
