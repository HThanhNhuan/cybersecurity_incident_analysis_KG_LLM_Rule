"""Integration tests for Structured Unverified LLM Detection Specification Draft Persistence (APP-5.4.3).

Verifies:
1. Case A: Draft VERIFIED -> Structured Unverified LLM Detection Specification Draft persisted at DRAFT_GENERATED, verified spec persisted separately as authoritative.
2. Case B: Draft NEEDS_REVISION -> Structured unverified draft fully persisted even though validation failed; no authoritative spec created.
3. Case C: Draft REJECTED -> Structured unverified draft fully persisted with validation error reasons; no rule created.
4. Security & Privacy Guard: No chain-of-thought, reasoning tokens, system prompt, or evaluation ground-truth keys.
5. Research Trace: Returns draft_status="UNVERIFIED" reflecting pre-validation status.
"""

from __future__ import annotations

import json
from pathlib import Path
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, Session

from backend.application.integration import ResearchRuntimeFactory
from backend.application.services import GenerationWorkflowService
from backend.application.integration.controlled_demo_llm_provider import ControlledDemoLLMProvider
from backend.application.research_trace.trace_builder import ResearchTraceBuilder
from backend.persistence.database import init_db
from backend.persistence.models import DetectionSpecificationRecord, SecurityTicketRecord, SigmaRuleRecord
from backend.persistence.repositories import SecurityTicketRepository
from scripts.security_event_adapter import SimulatorEvent, adapt_event_to_ticket_request


class ModifyingTestLLMProvider:
    """Test LLM provider that wraps ControlledDemoLLMProvider and injects specific flaws for validation testing."""

    def __init__(self, mode: str = "VALID"):
        self.base = ControlledDemoLLMProvider()
        self.mode = mode
        self.model = "controlled-modifier-v1"
        self.model_identifier = "controlled-modifier-v1"

    def generate(self, system_prompt: str, user_prompt: str, response_schema=None):
        base_out = self.base.generate(system_prompt, user_prompt, response_schema=response_schema)
        out = json.loads(json.dumps(base_out))

        if self.mode == "NEEDS_REVISION":
            # Inject ungrounded telemetry field in required_fields -> triggers needs_revision in validator
            out["required_fields"].append("ParentImage")
        elif self.mode == "REJECTED":
            # Inject unknown evidence ID citation -> triggers is_rejected in validator
            out["evidence_ids"].append("EID-UNKNOWN-UNGROUNDED-999")
        return out


@pytest.fixture
def test_env():
    repo_root = ResearchRuntimeFactory.resolve_repo_root()
    fixture_path = repo_root / "scripts" / "fixtures" / "security_events" / "case_01_powershell_encoded.json"
    with open(fixture_path, "r", encoding="utf-8") as f:
        event_dict = json.load(f)

    sim_event = SimulatorEvent.from_dict(event_dict)
    ticket_req = adapt_event_to_ticket_request(sim_event, ticket_id="TICKET-DRAFT-AUDIT-001")

    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    init_db(engine)
    session = sessionmaker(bind=engine, class_=Session)()

    ticket_rec = SecurityTicketRecord(
        id="ticket-uuid-audit-001",
        ticket_id=ticket_req["ticket_id"],
        title=ticket_req["title"],
        severity=ticket_req["severity"],
        status="INGESTED",
        raw_content=ticket_req["raw_content"],
        raw_hash="audit_hash_123",
        observables=[],
        quality_gate_result={},
    )
    SecurityTicketRepository(session).save(ticket_rec)
    runtime = ResearchRuntimeFactory.get_research_runtime()

    return {
        "session": session,
        "runtime": runtime,
        "repo_root": repo_root,
        "ticket_id": ticket_req["ticket_id"],
    }


def test_case_a_draft_verified(test_env):
    """Case A: Valid draft passes validation -> Draft persisted in DRAFT_GENERATED, verified spec persisted in DetectionSpecificationRecord."""
    session = test_env["session"]
    runtime = test_env["runtime"]
    workflow = GenerationWorkflowService(
        session=session,
        retriever=runtime.retriever,
        graph_service=runtime.graph_service,
        grounding_adapter=runtime.grounding_adapter,
        llm_provider=ControlledDemoLLMProvider(),
        repo_root=test_env["repo_root"],
    )

    gen_dto, rule_dto = workflow.run_generation(
        ticket_id=test_env["ticket_id"],
        mode="LIVE_GENERATION",
        logical_rule_id="LR-AUDIT-CASE-A",
    )

    assert gen_dto.status == "COMPLETED"
    assert gen_dto.current_stage == "RULE_READY"

    step_map = {s.stage_name: s for s in gen_dto.steps}
    draft_step = step_map["DRAFT_GENERATED"]
    assert draft_step.status == "SUCCESS"

    meta = draft_step.step_metadata
    assert meta["draft_status"] == "UNVERIFIED"
    assert "UNVERIFIED" in meta["unverified_notice"]
    assert meta["validation_status"] == "VERIFIED"
    assert meta["verified_spec_id"] is not None

    draft = meta["draft"]
    assert isinstance(draft, dict)
    assert draft["title"] is not None
    assert "log_source" in draft
    assert "required_fields" in draft
    assert "selection_conditions" in draft
    assert len(draft["selection_conditions"]) > 0
    assert "condition" in draft
    assert "evidence_ids" in draft
    assert len(draft["evidence_ids"]) > 0

    # Verify authoritative DetectionSpecificationRecord was created separately
    spec_rec = session.query(DetectionSpecificationRecord).filter_by(id=meta["verified_spec_id"]).first()
    assert spec_rec is not None
    assert spec_rec.validation_status == "VERIFIED"
    assert spec_rec.id == meta["verified_spec_id"]

    # Verify rule was created
    rule_rec = session.query(SigmaRuleRecord).filter_by(logical_rule_id="LR-AUDIT-CASE-A").first()
    assert rule_rec is not None
    assert rule_rec.detection_specification_id == spec_rec.id

    # Verify Research Trace returns draft_status="UNVERIFIED"
    trace = ResearchTraceBuilder(session).build_trace(gen_dto.id)
    assert trace.llm_draft is not None
    assert trace.llm_draft.draft_status == "UNVERIFIED"
    assert trace.llm_draft.draft is not None
    assert trace.llm_draft.draft_generated is True


def test_case_b_draft_needs_revision(test_env):
    """Case B: Draft triggers NEEDS_REVISION -> Draft is fully persisted in DRAFT_GENERATED; run fails; no verified spec created."""
    session = test_env["session"]
    runtime = test_env["runtime"]
    workflow = GenerationWorkflowService(
        session=session,
        retriever=runtime.retriever,
        graph_service=runtime.graph_service,
        grounding_adapter=runtime.grounding_adapter,
        llm_provider=ModifyingTestLLMProvider(mode="NEEDS_REVISION"),
        repo_root=test_env["repo_root"],
    )

    gen_dto, rule_dto = workflow.run_generation(
        ticket_id=test_env["ticket_id"],
        mode="LIVE_GENERATION",
        logical_rule_id="LR-AUDIT-CASE-B",
    )

    # Workflow must fail-closed at SPEC_VERIFIED
    assert gen_dto.status == "FAILED"
    assert gen_dto.current_stage == "SPEC_VERIFIED"
    assert gen_dto.error_code == "DETECTION_SPEC_NOT_VERIFIED"

    step_map = {s.stage_name: s for s in gen_dto.steps}

    # Draft step must still have SUCCESS execution status and full structured draft!
    draft_step = step_map["DRAFT_GENERATED"]
    assert draft_step.status == "SUCCESS"

    meta = draft_step.step_metadata
    assert meta["draft_status"] == "UNVERIFIED"
    assert meta["validation_status"] == "NEEDS_REVISION"
    assert len(meta["validation_messages"]) > 0
    assert any("ParentImage" in msg for msg in meta["validation_messages"])

    draft = meta["draft"]
    assert isinstance(draft, dict)
    assert "ParentImage" in draft["required_fields"]
    assert len(draft["selection_conditions"]) > 0

    # Authoritative DetectionSpecificationRecord must NOT be created!
    spec_recs = session.query(DetectionSpecificationRecord).filter_by(generation_run_id=gen_dto.id).all()
    assert len(spec_recs) == 0

    # No Sigma rule must be created
    rule_recs = session.query(SigmaRuleRecord).filter_by(generation_run_id=gen_dto.id).all()
    assert len(rule_recs) == 0

    # Verify Research Trace captures UNVERIFIED draft even on validation failure
    trace = ResearchTraceBuilder(session).build_trace(gen_dto.id)
    assert trace.llm_draft is not None
    assert trace.llm_draft.draft_status == "UNVERIFIED"
    assert trace.llm_draft.draft is not None


def test_case_c_draft_rejected(test_env):
    """Case C: Draft triggers REJECTED -> Draft is fully persisted with error reasons; run fails closed."""
    session = test_env["session"]
    runtime = test_env["runtime"]
    workflow = GenerationWorkflowService(
        session=session,
        retriever=runtime.retriever,
        graph_service=runtime.graph_service,
        grounding_adapter=runtime.grounding_adapter,
        llm_provider=ModifyingTestLLMProvider(mode="REJECTED"),
        repo_root=test_env["repo_root"],
    )

    gen_dto, rule_dto = workflow.run_generation(
        ticket_id=test_env["ticket_id"],
        mode="LIVE_GENERATION",
        logical_rule_id="LR-AUDIT-CASE-C",
    )

    assert gen_dto.status == "FAILED"
    assert gen_dto.current_stage == "SPEC_VERIFIED"
    assert gen_dto.error_code == "DETECTION_SPEC_NOT_VERIFIED"

    step_map = {s.stage_name: s for s in gen_dto.steps}
    draft_step = step_map["DRAFT_GENERATED"]
    assert draft_step.status == "SUCCESS"

    meta = draft_step.step_metadata
    assert meta["draft_status"] == "UNVERIFIED"
    assert meta["validation_status"] == "REJECTED"
    assert any("EID-UNKNOWN-UNGROUNDED-999" in msg for msg in meta["validation_messages"])

    # Draft remains fully retrievable
    draft = meta["draft"]
    assert "EID-UNKNOWN-UNGROUNDED-999" in draft["evidence_ids"]

    # Zero authoritative specs or rules created
    assert session.query(DetectionSpecificationRecord).filter_by(generation_run_id=gen_dto.id).count() == 0
    assert session.query(SigmaRuleRecord).filter_by(generation_run_id=gen_dto.id).count() == 0


def test_privacy_and_security_guard(test_env):
    """Verify that persisted draft metadata strictly excludes chain-of-thought, secrets, and evaluation keys."""
    session = test_env["session"]
    runtime = test_env["runtime"]
    workflow = GenerationWorkflowService(
        session=session,
        retriever=runtime.retriever,
        graph_service=runtime.graph_service,
        grounding_adapter=runtime.grounding_adapter,
        llm_provider=ControlledDemoLLMProvider(),
        repo_root=test_env["repo_root"],
    )

    gen_dto, _ = workflow.run_generation(
        ticket_id=test_env["ticket_id"],
        mode="LIVE_GENERATION",
    )

    step_map = {s.stage_name: s for s in gen_dto.steps}
    meta_json_str = json.dumps(step_map["DRAFT_GENERATED"].step_metadata).lower()

    # Privacy guards: no internal reasoning or chain of thought
    for forbidden in ["chain_of_thought", "internal_cot", "model_reasoning", "api_key", "authorization"]:
        assert forbidden not in meta_json_str, f"Forbidden privacy token '{forbidden}' leaked in metadata"

    # Leakage guards: no benchmark ground-truth answers
    for forbidden in ["ground_truth_label", "expected_label", "evaluation_answer", "benchmark_ground_truth"]:
        assert forbidden not in meta_json_str, f"Forbidden evaluation key '{forbidden}' leaked in metadata"
