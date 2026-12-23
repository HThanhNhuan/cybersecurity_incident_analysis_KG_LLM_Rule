"""Tests for application workflows: generation, replay, evaluation, versioning, and fail-closed policies."""

import os
import uuid
from datetime import datetime, timezone
from pathlib import Path

import pytest

from backend.application.dto import (
    EvaluationRunDTO,
    GenerationRunDTO,
    ReplayRunDTO,
    SecurityTicketDTO,
    SigmaRuleDTO,
)
from backend.application.seed import AuthoritativeSeedLoader
from backend.application.services import (
    EvaluationWorkflowService,
    GenerationWorkflowService,
    ReplayWorkflowService,
)
from backend.detection_spec.detection_spec_models import (
    AttackTechniqueReference,
    DetectionFilter,
    DetectionSelection,
    DetectionSpecification,
    LLMDetectionSpecificationDraft,
    ValidationStatus,
)
from backend.detection_spec.llm_provider import FakeLLMProvider
from backend.fusion.evidence_fusion_service import EvidenceFusionService
from backend.graph.expansion.graph_expansion_service import ExpansionResult
from backend.models.evidence import (
    EvidenceProvenance,
    EvidenceRole,
    EvidenceSource,
    EvidenceType,
    RecordHashBasis,
    UnifiedEvidenceRecord,
)
from backend.persistence import (
    DetectionSpecificationRecord,
    EvidenceSnapshotRecord,
    GenerationRunRecord,
    GenerationStepRecord,
    SecurityTicketRecord,
    SigmaRuleRecord,
    TranslationRunRecord,
    ValidationRunRecord,
    get_engine,
    get_session_factory,
    init_db,
)
from backend.rule_validation import ExternalSigmaValidator
from backend.rule_validation.sigma_validation_models import (
    ExternalSigmaValidationResult,
    ExternalValidationIssue,
    ValidationStatusLevel,
)
from backend.services.exact_match_retriever import ExactMatchRetriever


@pytest.fixture
def test_db_session(tmp_path: Path):
    """Provide an isolated, file-backed temporary SQLite database session."""
    db_file = tmp_path / "test_workflows.db"
    engine = get_engine(f"sqlite:///{db_file.as_posix()}")
    init_db(engine)
    factory = get_session_factory(engine)
    session = factory()
    try:
        yield session
    finally:
        session.close()


@pytest.fixture
def test_session_factory(tmp_path: Path):
    """Provide an engine factory for testing session reload."""
    db_file = tmp_path / "test_workflows_factory.db"
    engine = get_engine(f"sqlite:///{db_file.as_posix()}")
    init_db(engine)
    return get_session_factory(engine)


@pytest.fixture
def seeded_db_session(test_db_session):
    """Provide a database session pre-seeded with authoritative cases."""
    loader = AuthoritativeSeedLoader(test_db_session)
    loader.seed_all()
    return test_db_session


class MockGroundingAdapter:
    """Authoritative grounding adapter mock for tests."""

    def __init__(self, fields=None, log_sources=None):
        self.fields = fields or ["DestinationIp"]
        self.log_sources = log_sources or ["network_connection", "windows", "sysmon"]

    def apply_grounding(self, bundle, enriched_ticket):
        bundle.detection_context.required_fields = list(self.fields)
        bundle.detection_context.required_log_sources = list(self.log_sources)


class MockGraphExpansionService:
    """Mock Knowledge Graph service returning real ExpansionResult shape."""

    def __init__(self, node_count: int = 5, discovered_eids=None, paths=None):
        self.node_count = node_count
        self.discovered_evidence_ids = discovered_eids or ["ev_graph_discovered_001"]
        self.path_explanations = paths or ["T1071.001 -> ev_graph_discovered_001"]
        self.traversed_edges = []

    def expand(self, ticket=None, retrieval_results=None, seed_evidence_ids=None):
        return ExpansionResult(
            discovered_evidence_ids=list(self.discovered_evidence_ids),
            path_explanations=list(self.path_explanations),
            traversed_edges=list(self.traversed_edges),
            expansion_stats={"node_count": self.node_count},
        )


class IncompatibleGraphService:
    """Graph service that returns an object lacking required KG output interfaces."""

    def expand(self, ticket=None, retrieval_results=None):
        return object()


# ============================================================================
# 1. FROZEN DEMO WORKFLOW TESTS
# ============================================================================


def test_frozen_demo_projection_is_idempotent_zero_duplicates(seeded_db_session):
    """Verify opening frozen demo multiple times never creates duplicate rules, specs, or runs."""
    gen_svc = GenerationWorkflowService(seeded_db_session)

    init_rules_count = seeded_db_session.query(SigmaRuleRecord).count()
    init_runs_count = seeded_db_session.query(GenerationRunRecord).count()

    run_dto_1, rule_dto_1 = gen_svc.open_frozen_case("case_01_powershell_encoded")
    assert run_dto_1.status == "COMPLETED"
    assert run_dto_1.current_stage == "RULE_READY"
    assert run_dto_1.generation_architecture == "FROZEN_DEMO"
    assert rule_dto_1.logical_rule_id == "LR-WIN-PS-001"

    run_dto_2, rule_dto_2 = gen_svc.open_frozen_case("case_01_powershell_encoded")
    assert run_dto_2.id == run_dto_1.id
    assert rule_dto_2.id == rule_dto_1.id

    assert seeded_db_session.query(SigmaRuleRecord).count() == init_rules_count
    assert seeded_db_session.query(GenerationRunRecord).count() == init_runs_count


def test_frozen_demo_historical_step_contract(seeded_db_session):
    """Verify historical generation steps record duration_ms=null and execution_mode=IMPORTED_FROZEN or NOT_AVAILABLE."""
    gen_svc = GenerationWorkflowService(seeded_db_session)
    run_dto, _ = gen_svc.open_frozen_case("case_01_powershell_encoded")

    assert len(run_dto.steps) == 12
    for step in run_dto.steps:
        assert step.duration_ms is None
        assert step.execution_mode in ("IMPORTED_FROZEN", "NOT_AVAILABLE")

        if step.stage_name in ("SPEC_VERIFIED", "RULE_COMPILED", "RULE_VALIDATED", "RULE_READY"):
            assert step.execution_mode == "IMPORTED_FROZEN"
            assert step.status == "SUCCESS"
            assert step.source_artifact_path is not None
            assert step.source_artifact_sha256 is not None
        elif step.stage_name in ("RETRIEVAL_COMPLETED", "KG_COMPLETED", "FUSION_COMPLETED"):
            assert step.execution_mode == "NOT_AVAILABLE"
            assert step.status == "NOT_AVAILABLE"
            assert step.source_artifact_path is None

    # Provenance decoupling check: RULE_READY points to external_validation.json, NOT splunk_translation.json
    step_dict = {s.stage_name: s for s in run_dto.steps}
    ready_step = step_dict["RULE_READY"]
    assert ready_step.source_artifact_path.endswith("external_validation.json")
    assert not ready_step.source_artifact_path.endswith("splunk_translation.json")
    assert ready_step.step_metadata.get("note") == "Rule readiness verified by external Sigma conformance validation"

    # Translation provenance remains independently tracked in TranslationRunRecord
    trans_runs = seeded_db_session.query(TranslationRunRecord).all()
    assert len(trans_runs) >= 1
    splunk_trans = [t for t in trans_runs if t.target_backend == "splunk"]
    assert len(splunk_trans) >= 1
    assert splunk_trans[0].conversion_status == "SUCCESS"


# ============================================================================
# 2. LIVE GENERATION FAIL-CLOSED & INTEGRATION TESTS
# ============================================================================


def test_live_generation_fails_closed_as_application_integration_blocker_without_retriever(
    seeded_db_session,
):
    """Verify LIVE_GENERATION fails closed with APPLICATION_INTEGRATION_BLOCKER when no runtime retriever is available."""
    gen_svc = GenerationWorkflowService(seeded_db_session)

    ticket = SecurityTicketRecord(
        id=str(uuid.uuid4()),
        ticket_id="TICKET-CUSTOM-BLOCKER-001",
        title="Custom Blocker Ticket with PowerShell and Whoami",
        severity="HIGH",
        status="INGESTED",
        raw_content="Adversary ran powershell.exe -enc and whoami.exe on domain controller.",
        raw_hash="hash_blocker_001",
    )
    seeded_db_session.add(ticket)
    seeded_db_session.commit()

    run_dto, rule_dto = gen_svc.run_generation(
        ticket_id=ticket.id,
        mode="LIVE_GENERATION",
        logical_rule_id="LR-BLOCKER-001",
    )

    assert rule_dto is None
    assert run_dto.status == "FAILED"
    assert run_dto.error_code == "APPLICATION_INTEGRATION_BLOCKER"
    assert run_dto.current_stage == "RETRIEVAL_COMPLETED"

    steps_by_name = {s.stage_name: s for s in run_dto.steps}
    assert steps_by_name["CREATED"].status == "SUCCESS"
    assert steps_by_name["TICKET_INGESTED"].status == "SUCCESS"
    assert steps_by_name["ENRICHMENT_COMPLETED"].status == "SUCCESS"
    assert steps_by_name["RETRIEVAL_COMPLETED"].status == "FAILED"
    assert steps_by_name["RETRIEVAL_COMPLETED"].execution_mode == "NOT_AVAILABLE"

    # Subsequent stages must be SKIPPED
    assert steps_by_name["KG_COMPLETED"].status == "SKIPPED"
    assert steps_by_name["FUSION_COMPLETED"].status == "SKIPPED"
    assert steps_by_name["CONTEXT_BUILT"].status == "SKIPPED"
    assert steps_by_name["DRAFT_GENERATED"].status == "SKIPPED"
    assert steps_by_name["RULE_READY"].status == "SKIPPED"


def test_live_generation_fails_closed_without_grounding_adapter(seeded_db_session):
    """Verify LIVE_GENERATION fails closed at CONTEXT_BUILT with RUNTIME_GROUNDING_CONTRACT_NOT_AVAILABLE if no adapter provided."""
    prov = EvidenceProvenance(
        source=EvidenceSource.DIGITALSIDE,
        source_collection="test_unit",
        source_object_type="test_object",
        source_file="test.json",
        source_path="outputs/test.json",
        original_value="198.51.100.25",
        source_record_hash="a" * 64,
        record_hash_basis=RecordHashBasis.CANONICAL_JSON,
        extracted_at=datetime.now(timezone.utc),
    )
    ev_record = UnifiedEvidenceRecord(
        evidence_id="ev_ioc_real_001",
        evidence_role=EvidenceRole.OBSERVATION,
        evidence_type=EvidenceType.INDICATOR,
        source=EvidenceSource.DIGITALSIDE,
        raw_value="198.51.100.25",
        normalized_value="198.51.100.25",
        context="Observed C2 server T1071.001",
        provenance=prov,
        metadata={"ioc_type": "ipv4", "indicator_type": "ipv4"},
    )
    real_retriever = ExactMatchRetriever(evidence_records=[ev_record])

    gen_svc = GenerationWorkflowService(
        seeded_db_session,
        retriever=real_retriever,
        grounding_adapter=None,
    )

    ticket = SecurityTicketRecord(
        id=str(uuid.uuid4()),
        ticket_id="TICKET-GROUNDING-BLOCK-001",
        title="C2 Observable Without Grounding",
        severity="HIGH",
        status="INGESTED",
        raw_content="Inbound connection from 198.51.100.25 detected.",
        raw_hash="hash_grounding_001",
    )
    seeded_db_session.add(ticket)
    seeded_db_session.commit()

    run_dto, rule_dto = gen_svc.run_generation(
        ticket_id=ticket.id,
        mode="LIVE_GENERATION",
        logical_rule_id="LR-GROUNDING-BLOCK-001",
    )

    assert rule_dto is None
    assert run_dto.status == "FAILED"
    assert run_dto.error_code == "APPLICATION_INTEGRATION_BLOCKER"
    assert run_dto.current_stage == "CONTEXT_BUILT"

    steps_by_name = {s.stage_name: s for s in run_dto.steps}
    assert steps_by_name["CONTEXT_BUILT"].status == "FAILED"
    assert steps_by_name["CONTEXT_BUILT"].execution_mode == "NOT_AVAILABLE"
    assert (
        steps_by_name["CONTEXT_BUILT"].step_metadata.get("reason")
        == "RUNTIME_GROUNDING_CONTRACT_NOT_AVAILABLE"
    )


def test_grounding_code_contains_no_manual_heuristic_mappings():
    """Verify application GenerationWorkflowService contains no hardcoded ipv4/process grounding heuristics."""
    svc_path = (
        Path(__file__).resolve().parent.parent
        / "backend"
        / "application"
        / "services"
        / "generation_workflow_service.py"
    )
    content = svc_path.read_text(encoding="utf-8")

    assert "for obs in getattr(enriched_ticket, \"observables\"" not in content
    assert "bundle.detection_context.required_fields.append" not in content
    assert "DestinationHostname" not in content


# ============================================================================
# 3. KG OUTPUT INFLUENCE & ARCHITECTURE MODES
# ============================================================================


def test_live_generation_flat_retrieval_mode_honesty(seeded_db_session):
    """Verify FLAT_RETRIEVAL_NO_KG mode records KG as NOT_AVAILABLE, labels architecture, and completes without claiming KG."""
    prov = EvidenceProvenance(
        source=EvidenceSource.DIGITALSIDE,
        source_collection="test_unit",
        source_object_type="test_object",
        source_file="test.json",
        source_path="outputs/test.json",
        original_value="198.51.100.25",
        source_record_hash="a" * 64,
        record_hash_basis=RecordHashBasis.CANONICAL_JSON,
        extracted_at=datetime.now(timezone.utc),
    )
    ev_record = UnifiedEvidenceRecord(
        evidence_id="ev_ioc_real_001",
        evidence_role=EvidenceRole.OBSERVATION,
        evidence_type=EvidenceType.INDICATOR,
        source=EvidenceSource.DIGITALSIDE,
        raw_value="198.51.100.25",
        normalized_value="198.51.100.25",
        context="Observed C2 server T1071.001",
        provenance=prov,
        metadata={"ioc_type": "ipv4", "indicator_type": "ipv4"},
    )
    real_retriever = ExactMatchRetriever(evidence_records=[ev_record])

    draft = LLMDetectionSpecificationDraft(
        title="Detects Outbound Connection to 198.51.100.25",
        detection_objective="Matches network connection to known C2 server",
        attack_techniques=[
            AttackTechniqueReference(
                attack_id="T1071.001",
                technique_name="Web Protocols",
                subtechnique=True,
                parent_technique_id="T1071",
                evidence_ids=["ev_ioc_real_001"],
            )
        ],
        log_source={
            "category": "network_connection",
            "product": "windows",
            "service": "sysmon",
        },
        required_fields=["DestinationIp"],
        selection_conditions=[
            DetectionSelection(
                selection_id="selection_c2",
                field="DestinationIp",
                operator="equals",
                value="198.51.100.25",
                evidence_ids=["ev_ioc_real_001"],
            )
        ],
        filters=[],
        condition="selection_c2",
        rationale="Evidence grounds C2 destination.",
        model_confidence=0.95,
        evidence_ids=["ev_ioc_real_001"],
    )
    fake_provider = FakeLLMProvider([draft.model_dump()])

    svc_flat = GenerationWorkflowService(
        seeded_db_session,
        retriever=real_retriever,
        graph_service=None,  # Flat mode
        grounding_adapter=MockGroundingAdapter(),
        llm_provider=fake_provider,
    )

    ticket = SecurityTicketRecord(
        id=str(uuid.uuid4()),
        ticket_id="TICKET-FLAT-001",
        title="Flat Mode Test",
        severity="HIGH",
        status="INGESTED",
        raw_content="Connection from 198.51.100.25.",
        raw_hash="hash_flat_1",
    )
    seeded_db_session.add(ticket)
    seeded_db_session.commit()

    run_dto, rule_dto = svc_flat.run_generation(
        ticket_id=ticket.id,
        mode="LIVE_GENERATION",
        logical_rule_id="LR-FLAT-001",
    )

    assert run_dto.status == "COMPLETED"
    assert run_dto.current_stage == "RULE_READY"
    assert run_dto.generation_architecture == "FLAT_RETRIEVAL_NO_KG"

    steps = {s.stage_name: s for s in run_dto.steps}
    # KG stage must be NOT_AVAILABLE
    assert steps["KG_COMPLETED"].status == "NOT_AVAILABLE"
    assert steps["KG_COMPLETED"].execution_mode == "NOT_AVAILABLE"
    assert steps["KG_COMPLETED"].duration_ms is None
    assert steps["KG_COMPLETED"].step_metadata.get("kg_mode") == "NOT_AVAILABLE_FLAT_RETRIEVAL"

    # Remaining 11 stages must be SUCCESS
    for name, step in steps.items():
        if name != "KG_COMPLETED":
            assert step.status == "SUCCESS"
            assert step.execution_mode == "EXECUTED"

    # Lifecycle transitions CREATED and RULE_READY have duration_ms is None
    assert steps["CREATED"].duration_ms is None
    assert steps["RULE_READY"].duration_ms is None

    # Computational stages have measured durations (duration_ms is not None)
    for name in (
        "TICKET_INGESTED",
        "ENRICHMENT_COMPLETED",
        "RETRIEVAL_COMPLETED",
        "FUSION_COMPLETED",
        "CONTEXT_BUILT",
        "DRAFT_GENERATED",
        "SPEC_VERIFIED",
        "RULE_COMPILED",
        "RULE_VALIDATED",
    ):
        assert steps[name].duration_ms is not None

    # EvidenceSnapshot must clearly reflect flat retrieval mode
    snap = seeded_db_session.get(EvidenceSnapshotRecord, run_dto.evidence_snapshot.id)
    assert snap.summary_json.get("kg_mode") == "NOT_AVAILABLE_FLAT_RETRIEVAL"
    assert "kg_candidate_count" not in snap.summary_json


def test_live_generation_kg_fusion_dataflow_and_provenance(seeded_db_session):
    """Verify that when KG executes, its discovered evidence and paths actually pass into EvidenceFusionService and EvidenceSnapshot."""
    prov = EvidenceProvenance(
        source=EvidenceSource.DIGITALSIDE,
        source_collection="test_unit",
        source_object_type="test_object",
        source_file="test.json",
        source_path="outputs/test.json",
        original_value="198.51.100.25",
        source_record_hash="a" * 64,
        record_hash_basis=RecordHashBasis.CANONICAL_JSON,
        extracted_at=datetime.now(timezone.utc),
    )
    ev_record = UnifiedEvidenceRecord(
        evidence_id="ev_ioc_real_001",
        evidence_role=EvidenceRole.OBSERVATION,
        evidence_type=EvidenceType.INDICATOR,
        source=EvidenceSource.DIGITALSIDE,
        raw_value="198.51.100.25",
        normalized_value="198.51.100.25",
        context="Observed C2 server T1071.001",
        provenance=prov,
        metadata={"ioc_type": "ipv4", "indicator_type": "ipv4"},
    )
    real_retriever = ExactMatchRetriever(evidence_records=[ev_record])

    mock_kg = MockGraphExpansionService(
        node_count=8,
        discovered_eids=["ev_graph_discovered_999"],
        paths=["T1071.001 -[ASSOCIATED_WITH]-> ev_graph_discovered_999"],
    )

    draft = LLMDetectionSpecificationDraft(
        title="Detects Outbound Connection to 198.51.100.25",
        detection_objective="Matches network connection to known C2 server",
        attack_techniques=[
            AttackTechniqueReference(
                attack_id="T1071.001",
                technique_name="Web Protocols",
                subtechnique=True,
                parent_technique_id="T1071",
                evidence_ids=["ev_ioc_real_001"],
            )
        ],
        log_source={
            "category": "network_connection",
            "product": "windows",
            "service": "sysmon",
        },
        required_fields=["DestinationIp"],
        selection_conditions=[
            DetectionSelection(
                selection_id="selection_c2",
                field="DestinationIp",
                operator="equals",
                value="198.51.100.25",
                evidence_ids=["ev_ioc_real_001"],
            )
        ],
        filters=[],
        condition="selection_c2",
        rationale="Evidence grounds C2 destination.",
        model_confidence=0.95,
        evidence_ids=["ev_ioc_real_001"],
    )
    fake_provider = FakeLLMProvider([draft.model_dump()])

    gen_svc = GenerationWorkflowService(
        seeded_db_session,
        retriever=real_retriever,
        graph_service=mock_kg,
        grounding_adapter=MockGroundingAdapter(),
        llm_provider=fake_provider,
    )

    ticket = SecurityTicketRecord(
        id=str(uuid.uuid4()),
        ticket_id="TICKET-KG-DATAFLOW-001",
        title="KG Dataflow Test",
        severity="HIGH",
        status="INGESTED",
        raw_content="Connection from 198.51.100.25.",
        raw_hash="hash_kg_flow_1",
    )
    seeded_db_session.add(ticket)
    seeded_db_session.commit()

    run_dto, rule_dto = gen_svc.run_generation(
        ticket_id=ticket.id,
        mode="LIVE_GENERATION",
        logical_rule_id="LR-KG-FLOW-001",
    )

    assert run_dto.status == "COMPLETED"
    assert run_dto.generation_architecture == "KG_ASSISTED"

    # All 12 stages are SUCCESS EXECUTED in genuine KG-assisted mode
    assert len(run_dto.steps) == 12
    step_map = {s.stage_name: s for s in run_dto.steps}
    for step in run_dto.steps:
        assert step.status == "SUCCESS"
        assert step.execution_mode == "EXECUTED"

    # Lifecycle transitions CREATED and RULE_READY have duration_ms is None
    assert step_map["CREATED"].duration_ms is None
    assert step_map["RULE_READY"].duration_ms is None

    # Computational stages have measured durations (duration_ms is not None)
    for name in (
        "TICKET_INGESTED",
        "ENRICHMENT_COMPLETED",
        "RETRIEVAL_COMPLETED",
        "KG_COMPLETED",
        "FUSION_COMPLETED",
        "CONTEXT_BUILT",
        "DRAFT_GENERATED",
        "SPEC_VERIFIED",
        "RULE_COMPILED",
        "RULE_VALIDATED",
    ):
        assert step_map[name].duration_ms is not None

    # EvidenceSnapshot must record factual KG contribution
    snap = seeded_db_session.get(EvidenceSnapshotRecord, run_dto.evidence_snapshot.id)
    assert snap.summary_json.get("kg_mode") == "EXECUTED"
    assert snap.summary_json.get("kg_candidate_count") == 1
    assert snap.summary_json.get("kg_path_count") == 1
    assert "ev_graph_discovered_999" in snap.summary_json.get("kg_discovered_evidence_ids", [])


def test_live_generation_incompatible_graph_service_fails_closed(seeded_db_session):
    """Verify that if graph service produces output incompatible with EvidenceFusionService, it fails closed."""
    prov = EvidenceProvenance(
        source=EvidenceSource.DIGITALSIDE,
        source_collection="test_unit",
        source_object_type="test_object",
        source_file="test.json",
        source_path="outputs/test.json",
        original_value="198.51.100.25",
        source_record_hash="a" * 64,
        record_hash_basis=RecordHashBasis.CANONICAL_JSON,
        extracted_at=datetime.now(timezone.utc),
    )
    ev_record = UnifiedEvidenceRecord(
        evidence_id="ev_ioc_real_001",
        evidence_role=EvidenceRole.OBSERVATION,
        evidence_type=EvidenceType.INDICATOR,
        source=EvidenceSource.DIGITALSIDE,
        raw_value="198.51.100.25",
        normalized_value="198.51.100.25",
        context="Observed C2 server T1071.001",
        provenance=prov,
        metadata={"ioc_type": "ipv4", "indicator_type": "ipv4"},
    )
    real_retriever = ExactMatchRetriever(evidence_records=[ev_record])

    gen_svc = GenerationWorkflowService(
        seeded_db_session,
        retriever=real_retriever,
        graph_service=IncompatibleGraphService(),
        grounding_adapter=MockGroundingAdapter(),
    )

    ticket = SecurityTicketRecord(
        id=str(uuid.uuid4()),
        ticket_id="TICKET-KG-INCOMPAT-001",
        title="KG Incompat Test",
        severity="HIGH",
        status="INGESTED",
        raw_content="Connection from 198.51.100.25.",
        raw_hash="hash_kg_incompat_1",
    )
    seeded_db_session.add(ticket)
    seeded_db_session.commit()

    run_dto, rule_dto = gen_svc.run_generation(
        ticket_id=ticket.id,
        mode="LIVE_GENERATION",
        logical_rule_id="LR-KG-INCOMPAT-001",
    )

    assert rule_dto is None
    assert run_dto.status == "FAILED"
    assert run_dto.error_code == "APPLICATION_INTEGRATION_BLOCKER"
    assert run_dto.current_stage == "KG_COMPLETED"

    steps = {s.stage_name: s for s in run_dto.steps}
    assert steps["KG_COMPLETED"].status == "FAILED"
    assert (
        steps["KG_COMPLETED"].step_metadata.get("reason")
        == "RUNTIME_KG_FUSION_ADAPTER_NOT_AVAILABLE"
    )


# ============================================================================
# 4. HARD GATES: DETECTION SPEC VALIDATION & EXTERNAL SIGMA VALIDATION
# ============================================================================


def test_detection_specification_validation_hard_gate_failure(seeded_db_session):
    """Verify non-VERIFIED detection spec fails SPEC_VERIFIED, skips compilation, and creates no ACTIVE rule or spec record."""
    prov = EvidenceProvenance(
        source=EvidenceSource.DIGITALSIDE,
        source_collection="test_unit",
        source_object_type="test_object",
        source_file="test.json",
        source_path="outputs/test.json",
        original_value="198.51.100.25",
        source_record_hash="a" * 64,
        record_hash_basis=RecordHashBasis.CANONICAL_JSON,
        extracted_at=datetime.now(timezone.utc),
    )
    ev_record = UnifiedEvidenceRecord(
        evidence_id="ev_ioc_real_001",
        evidence_role=EvidenceRole.OBSERVATION,
        evidence_type=EvidenceType.INDICATOR,
        source=EvidenceSource.DIGITALSIDE,
        raw_value="198.51.100.25",
        normalized_value="198.51.100.25",
        context="Observed C2 server T1071.001",
        provenance=prov,
        metadata={"ioc_type": "ipv4", "indicator_type": "ipv4"},
    )
    real_retriever = ExactMatchRetriever(evidence_records=[ev_record])

    # Low model confidence (< 0.50) causes DetectionSpecValidator to reject spec with NEEDS_REVISION
    invalid_draft = LLMDetectionSpecificationDraft(
        title="Invalid Spec With Low Confidence",
        detection_objective="Fails verification due to low confidence threshold",
        attack_techniques=[
            AttackTechniqueReference(
                attack_id="T1071.001",
                technique_name="Web Protocols",
                subtechnique=True,
                parent_technique_id="T1071",
                evidence_ids=["ev_ioc_real_001"],
            )
        ],
        log_source={
            "category": "network_connection",
            "product": "windows",
            "service": "sysmon",
        },
        required_fields=["DestinationIp"],
        selection_conditions=[
            DetectionSelection(
                selection_id="selection_c2",
                field="UngroundedUnknownField",
                operator="equals",
                value="198.51.100.25",
                evidence_ids=["ev_ioc_real_001"],
            )
        ],
        filters=[],
        condition="selection_c2",
        rationale="Evidence grounds C2 destination.",
        model_confidence=0.95,
        evidence_ids=["ev_ioc_real_001"],
    )
    fake_provider = FakeLLMProvider([invalid_draft.model_dump()])

    gen_svc = GenerationWorkflowService(
        seeded_db_session,
        retriever=real_retriever,
        grounding_adapter=MockGroundingAdapter(),
        llm_provider=fake_provider,
    )

    ticket = SecurityTicketRecord(
        id=str(uuid.uuid4()),
        ticket_id="TICKET-SPEC-GATE-001",
        title="Spec Gate Test",
        severity="HIGH",
        status="INGESTED",
        raw_content="Connection from 198.51.100.25.",
        raw_hash="hash_spec_gate_1",
    )
    seeded_db_session.add(ticket)
    seeded_db_session.commit()

    run_dto, rule_dto = gen_svc.run_generation(
        ticket_id=ticket.id,
        mode="LIVE_GENERATION",
        logical_rule_id="LR-SPEC-GATE-001",
    )

    assert rule_dto is None
    assert run_dto.status == "FAILED"
    assert run_dto.error_code == "DETECTION_SPEC_NOT_VERIFIED"
    assert run_dto.safe_error_message == "Detection specification did not pass deterministic verification."
    assert run_dto.current_stage == "SPEC_VERIFIED"

    steps = {s.stage_name: s for s in run_dto.steps}
    # SPEC_VERIFIED must be FAILED, never SUCCESS
    assert steps["SPEC_VERIFIED"].status == "FAILED"
    assert steps["SPEC_VERIFIED"].execution_mode == "EXECUTED"

    # Subsequent stages must be SKIPPED
    assert steps["RULE_COMPILED"].status == "SKIPPED"
    assert steps["RULE_VALIDATED"].status == "SKIPPED"
    assert steps["RULE_READY"].status == "SKIPPED"

    # Assert no DetectionSpecificationRecord persisted
    spec_recs = (
        seeded_db_session.query(DetectionSpecificationRecord)
        .filter_by(generation_run_id=run_dto.id)
        .all()
    )
    assert len(spec_recs) == 0

    # Assert no ACTIVE rule created
    rule_recs = (
        seeded_db_session.query(SigmaRuleRecord)
        .filter_by(generation_run_id=run_dto.id)
        .all()
    )
    assert len(rule_recs) == 0


def test_external_sigma_validation_hard_gate_failure(seeded_db_session, monkeypatch):
    """Verify failed external validation marks RULE_VALIDATED as FAILED, persists ValidationRunRecord, and exposes no ACTIVE rule."""
    prov = EvidenceProvenance(
        source=EvidenceSource.DIGITALSIDE,
        source_collection="test_unit",
        source_object_type="test_object",
        source_file="test.json",
        source_path="outputs/test.json",
        original_value="198.51.100.25",
        source_record_hash="a" * 64,
        record_hash_basis=RecordHashBasis.CANONICAL_JSON,
        extracted_at=datetime.now(timezone.utc),
    )
    ev_record = UnifiedEvidenceRecord(
        evidence_id="ev_ioc_real_001",
        evidence_role=EvidenceRole.OBSERVATION,
        evidence_type=EvidenceType.INDICATOR,
        source=EvidenceSource.DIGITALSIDE,
        raw_value="198.51.100.25",
        normalized_value="198.51.100.25",
        context="Observed C2 server T1071.001",
        provenance=prov,
        metadata={"ioc_type": "ipv4", "indicator_type": "ipv4"},
    )
    real_retriever = ExactMatchRetriever(evidence_records=[ev_record])

    draft = LLMDetectionSpecificationDraft(
        title="Detects Outbound Connection to 198.51.100.25",
        detection_objective="Matches network connection to known C2 server",
        attack_techniques=[
            AttackTechniqueReference(
                attack_id="T1071.001",
                technique_name="Web Protocols",
                subtechnique=True,
                parent_technique_id="T1071",
                evidence_ids=["ev_ioc_real_001"],
            )
        ],
        log_source={
            "category": "network_connection",
            "product": "windows",
            "service": "sysmon",
        },
        required_fields=["DestinationIp"],
        selection_conditions=[
            DetectionSelection(
                selection_id="selection_c2",
                field="DestinationIp",
                operator="equals",
                value="198.51.100.25",
                evidence_ids=["ev_ioc_real_001"],
            )
        ],
        filters=[],
        condition="selection_c2",
        rationale="Evidence grounds C2 destination.",
        model_confidence=0.95,
        evidence_ids=["ev_ioc_real_001"],
    )
    fake_provider = FakeLLMProvider([draft.model_dump()])

    # Inject failure at the external validation boundary
    real_val = ExternalSigmaValidator().validate_yaml(
        "title: Valid\nlogsource:\n  category: process_creation\ndetection:\n  sel:\n    CommandLine: cmd\n  condition: sel\n"
    )
    mock_failed_result = real_val.model_copy(
        update={
            "overall_status": ValidationStatusLevel.FAIL,
            "pysigma_parse_status": ValidationStatusLevel.FAIL,
            "errors": [
                ExternalValidationIssue(
                    severity="ERROR",
                    issue_type="SYNTAX_ERROR",
                    message="Mock external pySigma parse failure.",
                    dimension="pysigma_parse",
                    source_tool="pysigma",
                )
            ],
        }
    )
    monkeypatch.setattr(
        ExternalSigmaValidator, "validate_yaml", lambda self, yaml_text: mock_failed_result
    )

    gen_svc = GenerationWorkflowService(
        seeded_db_session,
        retriever=real_retriever,
        grounding_adapter=MockGroundingAdapter(),
        llm_provider=fake_provider,
    )

    ticket = SecurityTicketRecord(
        id=str(uuid.uuid4()),
        ticket_id="TICKET-VAL-GATE-001",
        title="Validation Gate Test",
        severity="HIGH",
        status="INGESTED",
        raw_content="Connection from 198.51.100.25.",
        raw_hash="hash_val_gate_1",
    )
    seeded_db_session.add(ticket)
    seeded_db_session.commit()

    run_dto, rule_dto = gen_svc.run_generation(
        ticket_id=ticket.id,
        mode="LIVE_GENERATION",
        logical_rule_id="LR-VAL-GATE-001",
    )

    # Must NOT expose active rule
    assert rule_dto is None
    assert run_dto.status == "FAILED"
    assert run_dto.error_code == "SIGMA_CONFORMANCE_FAILED"
    assert run_dto.safe_error_message == "Generated Sigma rule failed external conformance validation."
    assert run_dto.current_stage == "RULE_VALIDATED"

    steps = {s.stage_name: s for s in run_dto.steps}
    assert steps["RULE_COMPILED"].status == "SUCCESS"
    assert steps["RULE_VALIDATED"].status == "FAILED"
    assert steps["RULE_VALIDATED"].execution_mode == "EXECUTED"
    assert steps["RULE_READY"].status == "SKIPPED"

    # ValidationRunRecord must be persisted with the failure result
    val_runs = (
        seeded_db_session.query(ValidationRunRecord)
        .all()
    )
    failed_val = next((v for v in val_runs if v.conformance_status == "CONFORMANCE_FAILED"), None)
    assert failed_val is not None
    assert failed_val.pysigma_valid is False
    assert failed_val.schema_valid is False

    # Stored rule must NOT be ACTIVE
    rule_rec = seeded_db_session.get(SigmaRuleRecord, failed_val.rule_id)
    assert rule_rec is not None
    assert rule_rec.status == "INVALID"


# ============================================================================
# 5. COMPLETED LIVE RUN RELATIONAL INVARIANT
# ============================================================================


def test_completed_live_run_relational_invariant_and_persistence(seeded_db_session):
    """Verify successful LIVE_GENERATION creates full relational lineage: run -> snapshot -> spec -> rule -> val -> trans."""
    prov = EvidenceProvenance(
        source=EvidenceSource.DIGITALSIDE,
        source_collection="test_unit",
        source_object_type="test_object",
        source_file="test.json",
        source_path="outputs/test.json",
        original_value="198.51.100.25",
        source_record_hash="a" * 64,
        record_hash_basis=RecordHashBasis.CANONICAL_JSON,
        extracted_at=datetime.now(timezone.utc),
    )
    ev_record = UnifiedEvidenceRecord(
        evidence_id="ev_ioc_real_001",
        evidence_role=EvidenceRole.OBSERVATION,
        evidence_type=EvidenceType.INDICATOR,
        source=EvidenceSource.DIGITALSIDE,
        raw_value="198.51.100.25",
        normalized_value="198.51.100.25",
        context="Observed C2 server T1071.001",
        provenance=prov,
        metadata={"ioc_type": "ipv4", "indicator_type": "ipv4"},
    )
    real_retriever = ExactMatchRetriever(evidence_records=[ev_record])

    draft = LLMDetectionSpecificationDraft(
        title="Detects Outbound Connection to 198.51.100.25",
        detection_objective="Matches network connection to known C2 server",
        attack_techniques=[
            AttackTechniqueReference(
                attack_id="T1071.001",
                technique_name="Web Protocols",
                subtechnique=True,
                parent_technique_id="T1071",
                evidence_ids=["ev_ioc_real_001"],
            )
        ],
        log_source={
            "category": "network_connection",
            "product": "windows",
            "service": "sysmon",
        },
        required_fields=["DestinationIp"],
        selection_conditions=[
            DetectionSelection(
                selection_id="selection_c2",
                field="DestinationIp",
                operator="equals",
                value="198.51.100.25",
                evidence_ids=["ev_ioc_real_001"],
                rationale="Matches high-confidence C2 observable.",
            )
        ],
        filters=[],
        condition="selection_c2",
        rationale="Evidence ev_ioc_real_001 grounds C2 network destination.",
        model_confidence=0.95,
        evidence_ids=["ev_ioc_real_001"],
        limitations=["Only matches hard-coded IPv4."],
    )
    fake_provider = FakeLLMProvider([draft.model_dump()])

    gen_svc = GenerationWorkflowService(
        seeded_db_session,
        retriever=real_retriever,
        graph_service=MockGraphExpansionService(),
        grounding_adapter=MockGroundingAdapter(),
        llm_provider=fake_provider,
    )

    ticket = SecurityTicketRecord(
        id=str(uuid.uuid4()),
        ticket_id="TICKET-LINEAGE-001",
        title="Outbound C2 Lineage Test",
        severity="HIGH",
        status="INGESTED",
        raw_content="Suspicious connection to 198.51.100.25 observed.",
        raw_hash="hash_lineage_001",
    )
    seeded_db_session.add(ticket)
    seeded_db_session.commit()

    run_dto, rule_dto = gen_svc.run_generation(
        ticket_id=ticket.id,
        mode="LIVE_GENERATION",
        logical_rule_id="LR-NET-LINEAGE-001",
    )

    assert run_dto.status == "COMPLETED"
    assert rule_dto is not None

    run_rec = seeded_db_session.get(GenerationRunRecord, run_dto.id)
    assert run_rec is not None
    assert len(run_rec.steps) == 12

    # Lifecycle transitions CREATED and RULE_READY have duration_ms is None
    step_rec_map = {s.stage_name: s for s in run_rec.steps}
    assert step_rec_map["CREATED"].duration_ms is None
    assert step_rec_map["RULE_READY"].duration_ms is None

    # Computational stages have measured durations (duration_ms is not None)
    for name in (
        "TICKET_INGESTED",
        "ENRICHMENT_COMPLETED",
        "RETRIEVAL_COMPLETED",
        "KG_COMPLETED",
        "FUSION_COMPLETED",
        "CONTEXT_BUILT",
        "DRAFT_GENERATED",
        "SPEC_VERIFIED",
        "RULE_COMPILED",
        "RULE_VALIDATED",
    ):
        assert step_rec_map[name].duration_ms is not None

    # 1. EvidenceSnapshotRecord exists
    assert run_rec.evidence_snapshot is not None
    assert run_rec.evidence_snapshot.generation_run_id == run_rec.id
    assert run_rec.evidence_snapshot.summary_json.get("kg_mode") == "EXECUTED"

    # 2. DetectionSpecificationRecord exists
    assert run_rec.detection_specification is not None
    spec_rec = run_rec.detection_specification
    assert spec_rec.generation_run_id == run_rec.id
    assert spec_rec.validation_status == "VERIFIED"
    assert len(spec_rec.spec_hash) == 64

    # 3. SigmaRuleRecord exists and references detection_specification_id
    rule_rec = seeded_db_session.get(SigmaRuleRecord, rule_dto.id)
    assert rule_rec is not None
    assert rule_rec.detection_specification_id is not None
    assert rule_rec.detection_specification_id == spec_rec.id
    assert rule_rec.generation_run_id == run_rec.id
    assert rule_rec.status == "ACTIVE"

    # 4. ValidationRunRecord exists
    val_runs = (
        seeded_db_session.query(ValidationRunRecord)
        .filter_by(rule_id=rule_rec.id)
        .all()
    )
    assert len(val_runs) >= 1
    assert val_runs[0].conformance_status == "CONFORMANCE_VERIFIED"
    assert val_runs[0].pysigma_valid is True

    # 5. TranslationRunRecord exists
    trans_runs = (
        seeded_db_session.query(TranslationRunRecord)
        .filter_by(rule_id=rule_rec.id)
        .all()
    )
    assert len(trans_runs) >= 1
    assert trans_runs[0].target_backend == "splunk"
    assert trans_runs[0].conversion_status == "SUCCESS"


# ============================================================================
# 6. ERROR PERSISTENCE & SANITIZATION TESTS
# ============================================================================


def test_error_persistence_and_sanitization_across_sessions(test_session_factory):
    """Verify safe_error_message contains no local paths and persists cleanly across database sessions."""
    session1 = test_session_factory()
    gen_svc = GenerationWorkflowService(session1)

    ticket = SecurityTicketRecord(
        id=str(uuid.uuid4()),
        ticket_id="TICKET-ERR-TEST-001",
        title="Error Test Ticket",
        severity="HIGH",
        status="INGESTED",
        raw_content="Raw content trigger.",
        raw_hash="hash_err_001",
    )
    session1.add(ticket)
    session1.commit()

    run_dto, _ = gen_svc.run_generation(
        ticket_id=ticket.id,
        mode="LIVE_GENERATION",
        logical_rule_id="LR-ERR-001",
    )

    assert run_dto.status == "FAILED"
    safe_msg = run_dto.safe_error_message
    assert safe_msg is not None
    assert "c:\\" not in safe_msg.lower()
    assert "thesis-cti" not in safe_msg
    assert "traceback" not in safe_msg.lower()

    run_id = run_dto.id
    session1.close()

    session2 = test_session_factory()
    reloaded_run = session2.get(GenerationRunRecord, run_id)
    assert reloaded_run is not None
    assert reloaded_run.status == "FAILED"
    assert reloaded_run.safe_error_message == safe_msg
    assert reloaded_run.error_code == "APPLICATION_INTEGRATION_BLOCKER"
    session2.close()


# ============================================================================
# 7. REPLAY WORKFLOW TESTS
# ============================================================================


def test_replay_workflow_case_01_no_match_is_success(seeded_db_session):
    """Verify Case 01 replay returns NO_MATCH with zero errors as a successful run."""
    replay_svc = ReplayWorkflowService(seeded_db_session)
    rule = seeded_db_session.query(SigmaRuleRecord).filter_by(logical_rule_id="LR-WIN-PS-001").first()
    assert rule is not None

    replay_dto = replay_svc.run_replay(rule.id)

    assert isinstance(replay_dto, ReplayRunDTO)
    assert replay_dto.replay_status == "NO_MATCH"
    assert replay_dto.execution_error_count == 0
    assert replay_dto.match_count == 0
    assert replay_dto.events_evaluated > 0


def test_replay_workflow_case_02_pass_with_raw_alerts_unknown(seeded_db_session):
    """Verify Case 02 replay captures 17 alerts labeled UNKNOWN with status PASS."""
    replay_svc = ReplayWorkflowService(seeded_db_session)
    rule = seeded_db_session.query(SigmaRuleRecord).filter_by(logical_rule_id="LR-WIN-SCHTASKS-002").first()
    assert rule is not None

    replay_dto = replay_svc.run_replay(rule.id)

    assert replay_dto.replay_status == "PASS"
    assert replay_dto.match_count == 17
    assert replay_dto.execution_error_count == 0
    assert len(replay_dto.raw_matches) == 17

    for match in replay_dto.raw_matches:
        assert match.get("alert_classification") == "UNKNOWN"


def test_replay_workflow_case_03_missing_telemetry_records_tool_error(seeded_db_session):
    """Verify Case 03 replay missing network telemetry records TOOL_ERROR."""
    replay_svc = ReplayWorkflowService(seeded_db_session)
    rule = seeded_db_session.query(SigmaRuleRecord).filter_by(logical_rule_id="LR-NET-C2-003").first()
    assert rule is not None

    replay_dto = replay_svc.run_replay(rule.id)

    assert replay_dto.replay_status == "TOOL_ERROR"
    assert replay_dto.execution_error_count > 0


# ============================================================================
# 8. EVALUATION WORKFLOW & BENCHMARK SAFETY TESTS
# ============================================================================


def test_evaluation_workflow_case_01_controlled_benchmark_metrics(seeded_db_session):
    """Verify Case 01 evaluation achieves expected metrics against controlled benchmark."""
    eval_svc = EvaluationWorkflowService(seeded_db_session)
    rule = seeded_db_session.query(SigmaRuleRecord).filter_by(logical_rule_id="LR-WIN-PS-001").first()
    assert rule is not None

    eval_dto = eval_svc.run_evaluation(rule.id)

    assert isinstance(eval_dto, EvaluationRunDTO)
    assert eval_dto.evaluation_status in ("EVALUATED", "PARTIALLY_EVALUATED")
    assert eval_dto.ground_truth_status == "AVAILABLE"
    assert eval_dto.benchmark_type == "CONTROLLED_PROCEDURE_DERIVED"
    assert eval_dto.precision == 1.0
    assert eval_dto.recall == 1.0
    assert eval_dto.f1_score == 1.0
    assert eval_dto.tp == 3
    assert eval_dto.fp == 0


def test_evaluation_workflow_case_03_controlled_evaluation_available(seeded_db_session):
    """Verify Case 03 evaluation is AVAILABLE with formal metrics despite replay TOOL_ERROR."""
    eval_svc = EvaluationWorkflowService(seeded_db_session)
    rule = seeded_db_session.query(SigmaRuleRecord).filter_by(logical_rule_id="LR-NET-C2-003").first()
    assert rule is not None

    eval_dto = eval_svc.run_evaluation(rule.id, case_id="case_03_c2_network_connection")

    assert eval_dto.evaluation_status in ("EVALUATED", "PARTIALLY_EVALUATED")
    assert eval_dto.ground_truth_status == "AVAILABLE"
    assert eval_dto.benchmark_type == "CONTROLLED_PROCEDURE_DERIVED"
    assert eval_dto.precision == 1.0
    assert eval_dto.recall == 1.0
    assert eval_dto.f1_score == 1.0
    assert eval_dto.tp == 2
    assert eval_dto.fp == 0


def test_evaluation_workflow_custom_rule_fails_closed_with_unresolved_leakage(seeded_db_session):
    """Verify custom rule without independent labels fails closed to GROUND_TRUTH_UNAVAILABLE with null metrics and UNRESOLVED leakage."""
    eval_svc = EvaluationWorkflowService(seeded_db_session)

    custom_rule = SigmaRuleRecord(
        id=str(uuid.uuid4()),
        logical_rule_id="LR-AD-HOC-CUSTOM-001",
        version=1,
        title="Custom Rule Without Ground Truth",
        level="low",
        sigma_yaml="title: custom",
        artifact_sha256="sha_custom",
        status="ACTIVE",
    )
    seeded_db_session.add(custom_rule)
    seeded_db_session.commit()

    eval_dto = eval_svc.run_evaluation(custom_rule.id)

    assert eval_dto.evaluation_status == "GROUND_TRUTH_UNAVAILABLE"
    assert eval_dto.ground_truth_status == "GROUND_TRUTH_UNAVAILABLE"
    assert eval_dto.benchmark_type == "NONE"
    assert eval_dto.leakage_status == "UNRESOLVED"
    assert eval_dto.precision is None
    assert eval_dto.recall is None
    assert eval_dto.f1_score is None
    assert eval_dto.false_positive_rate is None
    assert eval_dto.tp is None
    assert eval_dto.fp is None
    assert eval_dto.tn is None
    assert eval_dto.fn is None


def test_benchmark_safety_custom_rule_with_powershell_in_title_fails_closed(seeded_db_session):
    """Verify custom rule containing 'powershell' in title cannot match Case 01 via fuzzy matching."""
    eval_svc = EvaluationWorkflowService(seeded_db_session)

    ps_rule = SigmaRuleRecord(
        id=str(uuid.uuid4()),
        logical_rule_id="LR-CUSTOM-POWERSHELL-001",
        version=1,
        title="PowerShell Monitoring and Script Execution",
        level="high",
        sigma_yaml="title: Custom PowerShell",
        artifact_sha256="sha_custom_ps",
        status="ACTIVE",
    )
    seeded_db_session.add(ps_rule)
    seeded_db_session.commit()

    eval_dto = eval_svc.run_evaluation(ps_rule.id)

    assert eval_dto.evaluation_status == "GROUND_TRUTH_UNAVAILABLE"
    assert eval_dto.ground_truth_status == "GROUND_TRUTH_UNAVAILABLE"
    assert eval_dto.precision is None
    assert eval_dto.tp is None


def test_benchmark_safety_custom_rule_with_schtasks_in_title_fails_closed(seeded_db_session):
    """Verify custom rule containing 'schtasks' in title cannot match Case 02 via fuzzy matching."""
    eval_svc = EvaluationWorkflowService(seeded_db_session)

    schtasks_rule = SigmaRuleRecord(
        id=str(uuid.uuid4()),
        logical_rule_id="LR-CUSTOM-SCHTASKS-001",
        version=1,
        title="Schtasks scheduled task creation monitor",
        level="high",
        sigma_yaml="title: Custom Schtasks",
        artifact_sha256="sha_custom_sch",
        status="ACTIVE",
    )
    seeded_db_session.add(schtasks_rule)
    seeded_db_session.commit()

    eval_dto = eval_svc.run_evaluation(schtasks_rule.id)

    assert eval_dto.evaluation_status == "GROUND_TRUTH_UNAVAILABLE"
    assert eval_dto.ground_truth_status == "GROUND_TRUTH_UNAVAILABLE"
    assert eval_dto.precision is None
    assert eval_dto.tp is None


def test_benchmark_safety_cannot_force_case_01_on_custom_rule_via_explicit_case_id(seeded_db_session):
    """Verify caller cannot force custom rule into case_01 via explicit case_id argument."""
    eval_svc = EvaluationWorkflowService(seeded_db_session)

    custom_rule = SigmaRuleRecord(
        id=str(uuid.uuid4()),
        logical_rule_id="LR-FORCED-001",
        version=1,
        title="Arbitrary Custom Rule",
        level="high",
        sigma_yaml="title: Custom",
        artifact_sha256="sha_custom_forced",
        status="ACTIVE",
    )
    seeded_db_session.add(custom_rule)
    seeded_db_session.commit()

    eval_dto = eval_svc.run_evaluation(custom_rule.id, case_id="case_01_powershell_encoded")

    assert eval_dto.evaluation_status == "GROUND_TRUTH_UNAVAILABLE"
    assert eval_dto.ground_truth_status == "GROUND_TRUTH_UNAVAILABLE"
    assert eval_dto.precision is None
    assert eval_dto.tp is None


# ============================================================================
# 9. RULE VERSIONING & IMMUTABILITY TESTS
# ============================================================================


def test_rule_version_increment_leaves_previous_version_unchanged(seeded_db_session):
    """Verify generating rule with existing logical_rule_id appends version 2 without modifying version 1 byte-for-byte."""
    prov = EvidenceProvenance(
        source=EvidenceSource.DIGITALSIDE,
        source_collection="test_unit",
        source_object_type="test_object",
        source_file="test.json",
        source_path="outputs/test.json",
        original_value="198.51.100.25",
        source_record_hash="a" * 64,
        record_hash_basis=RecordHashBasis.CANONICAL_JSON,
        extracted_at=datetime.now(timezone.utc),
    )
    ev_record = UnifiedEvidenceRecord(
        evidence_id="ev_ioc_real_001",
        evidence_role=EvidenceRole.OBSERVATION,
        evidence_type=EvidenceType.INDICATOR,
        source=EvidenceSource.DIGITALSIDE,
        raw_value="198.51.100.25",
        normalized_value="198.51.100.25",
        context="Observed C2 server T1071.001",
        provenance=prov,
        metadata={"ioc_type": "ipv4", "indicator_type": "ipv4"},
    )
    real_retriever = ExactMatchRetriever(evidence_records=[ev_record])

    draft = LLMDetectionSpecificationDraft(
        title="Suspicious Encoded PowerShell Execution V2",
        detection_objective="Detects updated execution predicates.",
        attack_techniques=[
            AttackTechniqueReference(
                attack_id="T1071.001",
                technique_name="Web Protocols",
                subtechnique=True,
                parent_technique_id="T1071",
                evidence_ids=["ev_ioc_real_001"],
            )
        ],
        log_source={
            "category": "network_connection",
            "product": "windows",
            "service": "sysmon",
        },
        required_fields=["DestinationIp"],
        selection_conditions=[
            DetectionSelection(
                selection_id="selection_v2",
                field="DestinationIp",
                operator="equals",
                value="198.51.100.25",
                evidence_ids=["ev_ioc_real_001"],
            )
        ],
        filters=[],
        condition="selection_v2",
        rationale="Updated evidence grounds new version.",
        model_confidence=0.90,
        evidence_ids=["ev_ioc_real_001"],
        limitations=["Applies to v2."],
    )
    fake_provider = FakeLLMProvider([draft.model_dump()])

    gen_svc = GenerationWorkflowService(
        seeded_db_session,
        retriever=real_retriever,
        graph_service=MockGraphExpansionService(),
        grounding_adapter=MockGroundingAdapter(),
        llm_provider=fake_provider,
    )

    ticket = seeded_db_session.query(SecurityTicketRecord).filter_by(ticket_id="TICKET-LLM-001").first()
    ticket.raw_content = f"{ticket.raw_content} contacting 198.51.100.25"
    seeded_db_session.commit()

    rule_v1_before = (
        seeded_db_session.query(SigmaRuleRecord)
        .filter_by(logical_rule_id="LR-WIN-PS-001", version=1)
        .first()
    )
    v1_yaml_before = rule_v1_before.sigma_yaml
    v1_sha_before = rule_v1_before.artifact_sha256

    run_dto, rule_dto = gen_svc.run_generation(
        ticket_id=ticket.id,
        mode="LIVE_GENERATION",
        logical_rule_id="LR-WIN-PS-001",
    )

    assert rule_dto is not None
    assert rule_dto.logical_rule_id == "LR-WIN-PS-001"
    assert rule_dto.version == 2

    rule_v1_after = (
        seeded_db_session.query(SigmaRuleRecord)
        .filter_by(logical_rule_id="LR-WIN-PS-001", version=1)
        .first()
    )
    assert rule_v1_after.sigma_yaml == v1_yaml_before
    assert rule_v1_after.artifact_sha256 == v1_sha_before

    rule_v2 = (
        seeded_db_session.query(SigmaRuleRecord)
        .filter_by(logical_rule_id="LR-WIN-PS-001", version=2)
        .first()
    )
    assert rule_v2 is not None
    assert rule_v2.version == 2
