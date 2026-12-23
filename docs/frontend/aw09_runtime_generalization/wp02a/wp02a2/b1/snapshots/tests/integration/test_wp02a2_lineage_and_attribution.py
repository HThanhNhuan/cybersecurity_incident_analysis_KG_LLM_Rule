"""AW09-WP02A.2-B1 Offline Integration Tests: 6-Stage Lineage, Claim Attribution, Isolation, & Legacy Compatibility."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import json
import socket
import uuid
from typing import Any, Dict, List

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from backend.api.main import create_app
from backend.application.dto.generation_dto import GenerationRunDTO
from backend.application.integration.research_runtime_factory import ResearchRuntimeFactory
from backend.application.research_trace.trace_builder import ResearchTraceBuilder
from backend.application.services.generation_workflow_service import GenerationWorkflowService
from backend.detection_spec.llm_provider import FakeLLMProvider
from backend.graph.expansion.graph_expansion_service import GraphExpansionService
from backend.graph.graph_schema import (
    BenchmarkScenarioNode,
    CanonicalEntityNode,
    EdgeConfidenceTier,
    EdgeProvenance,
    EvidenceNode,
    GraphScope,
    KGEdge,
    RelationType,
)
from backend.graph.knowledge_graph_builder import RuntimeKnowledgeGraph
from backend.models.evidence import (
    EvidenceProvenance,
    EvidenceRole,
    EvidenceSource,
    EvidenceType,
    RecordHashBasis,
    UnifiedEvidenceRecord,
)
from backend.persistence.database import Base
from backend.persistence.models import (
    GenerationRunRecord,
    GenerationStepRecord,
    SecurityTicketRecord,
)
from backend.services.exact_match_retriever import ExactMatchRetriever


@pytest.fixture(autouse=True)
def _block_outbound_network(monkeypatch: pytest.MonkeyPatch) -> None:
    orig_connect = socket.socket.connect

    def _guarded_connect(self, address):
        host = str(address[0]) if isinstance(address, tuple) and address else str(address)
        if host not in ("127.0.0.1", "::1", "localhost"):
            raise AssertionError(f"Offline test attempted outbound network connect to {address!r}")
        return orig_connect(self, address)

    monkeypatch.setattr(socket.socket, "connect", _guarded_connect)


class _TestGroundingAdapter:
    def apply_grounding(self, bundle: Any, ticket: Any) -> None:
        if not bundle.detection_context.required_fields:
            bundle.detection_context.required_fields = ["DestinationIp", "Image", "CommandLine"]
        if not bundle.detection_context.required_log_sources:
            bundle.detection_context.required_log_sources = ["process_creation", "windows", "sysmon", "network_connection"]
        if not bundle.detection_context.platforms:
            bundle.detection_context.platforms = ["Windows"]


def _prov(tag: str = "int") -> EdgeProvenance:
    return EdgeProvenance(
        source_file=f"{tag}.json",
        source_path=f"outputs/{tag}.json",
        source_collection="integration_test",
        source_record_id=tag,
        loader_module="test_wp02a2_int",
        is_deterministic=True,
    )


def _ev_prov() -> EvidenceProvenance:
    return EvidenceProvenance(
        source=EvidenceSource.DIGITALSIDE,
        source_collection="integration_test",
        source_object_type="evidence",
        source_file="int.json",
        source_path="outputs/int.json",
        original_value="198.51.100.77",
        source_record_hash="a" * 64,
        record_hash_basis=RecordHashBasis.CANONICAL_JSON,
        extracted_at=datetime.now(timezone.utc),
    )


def _seed_ticket(db: Session, suffix: str) -> SecurityTicketRecord:
    raw_text = (
        "Windows Sysmon EventID 1: powershell.exe -EncodedCommand SQBFAFgA contacting C2 198.51.100.77 (T1059.001)."
    )
    rec = SecurityTicketRecord(
        id=str(uuid.uuid4()),
        ticket_id=f"TKT-B1-{suffix}-{uuid.uuid4().hex[:6]}",
        title="PowerShell Encoded Command Execution",
        severity="HIGH",
        status="INGESTED",
        raw_content=raw_text,
        raw_hash=hashlib.sha256(raw_text.encode("utf-8")).hexdigest(),
        observables=[{"type": "ipv4", "value": "198.51.100.77"}],
        quality_gate_result={},
        created_at=datetime.now(timezone.utc),
    )
    db.add(rec)
    db.commit()
    return rec


def _build_mixed_runtime_setup(*, include_scenario_node: bool = False):
    ev_flat = UnifiedEvidenceRecord(
        evidence_id="ev_flat_ip",
        evidence_role=EvidenceRole.OBSERVATION,
        evidence_type=EvidenceType.INDICATOR,
        source=EvidenceSource.DIGITALSIDE,
        raw_value="198.51.100.77",
        normalized_value="198.51.100.77",
        context="C2 IP 198.51.100.77 contacted by powershell process",
        provenance=_ev_prov(),
        metadata={"ioc_type": "ipv4", "indicator_type": "ipv4"},
    )
    retriever = ExactMatchRetriever(evidence_records=[ev_flat])

    n_seed = EvidenceNode(
        node_id="evidence:ev_flat_ip",
        evidence_id="ev_flat_ip",
        evidence_role="observation",
        evidence_type="indicator",
        raw_value="198.51.100.77",
        normalized_value="198.51.100.77",
        context="C2 IP 198.51.100.77 contacted by powershell process",
        source="digitalside",
    )
    n_ent = CanonicalEntityNode(
        node_id="entity:tool:powershell",
        canonical_entity_id="tool:powershell",
        entity_type="tool",
        canonical_value="powershell",
        display_name="PowerShell",
        resolution_strength="DETERMINISTIC",
    )
    n_kg_supp = EvidenceNode(
        node_id="evidence:ev_kg_enc",
        evidence_id="ev_kg_enc",
        evidence_role="observation",
        evidence_type="analytic",
        raw_value="-EncodedCommand",
        normalized_value="-encodedcommand",
        context="CommandLine uses -EncodedCommand flag with powershell process",
        source="mitre_attack",
    )
    n_kg_unrel = EvidenceNode(
        node_id="evidence:ev_kg_dns_unrel",
        evidence_id="ev_kg_dns_unrel",
        evidence_role="observation",
        evidence_type="indicator",
        raw_value="bind9.named.conf",
        normalized_value="bind9.named.conf",
        context="Unrelated DNS named.conf configuration indicator",
        source="mitre_attack",
    )

    edges_list = [
        KGEdge(
            edge_id="e_flat_to_ent",
            source_id=n_seed.node_id,
            target_id=n_ent.node_id,
            relation_type=RelationType.EVIDENCE_REFERS_TO,
            confidence_tier=EdgeConfidenceTier.DETERMINISTIC,
            confidence=1.0,
            graph_scope=GraphScope.OPERATIONAL,
            provenance=_prov("e1"),
        ),
        KGEdge(
            edge_id="e_kg1_to_ent",
            source_id=n_kg_supp.node_id,
            target_id=n_ent.node_id,
            relation_type=RelationType.EVIDENCE_REFERS_TO,
            confidence_tier=EdgeConfidenceTier.DETERMINISTIC,
            confidence=1.0,
            graph_scope=GraphScope.OPERATIONAL,
            provenance=_prov("e2"),
        ),
        KGEdge(
            edge_id="e_kg2_to_ent",
            source_id=n_kg_unrel.node_id,
            target_id=n_ent.node_id,
            relation_type=RelationType.EVIDENCE_REFERS_TO,
            confidence_tier=EdgeConfidenceTier.DETERMINISTIC,
            confidence=1.0,
            graph_scope=GraphScope.OPERATIONAL,
            provenance=_prov("e3"),
        ),
    ]
    nodes = {n.node_id: n for n in (n_seed, n_ent, n_kg_supp, n_kg_unrel)}
    if include_scenario_node:
        scn = BenchmarkScenarioNode(node_id="scenario:leaked_scn", task_id="leaked_scn")
        nodes[scn.node_id] = scn
        edges_list.append(
            KGEdge(
                edge_id="e_to_scn",
                source_id=n_seed.node_id,
                target_id=scn.node_id,
                relation_type=RelationType.RELATED_TO_SCENARIO,
                confidence_tier=EdgeConfidenceTier.DETERMINISTIC,
                confidence=1.0,
                graph_scope=GraphScope.OPERATIONAL,
                provenance=_prov("scn"),
            )
        )

    outgoing: Dict[str, List[KGEdge]] = {}
    incoming: Dict[str, List[KGEdge]] = {}
    for e in edges_list:
        outgoing.setdefault(e.source_id, []).append(e)
        incoming.setdefault(e.target_id, []).append(e)

    rg = RuntimeKnowledgeGraph(
        nodes=nodes,
        edges={e.edge_id: e for e in edges_list},
        outgoing=outgoing,
        incoming=incoming,
        evidence_by_id={
            "ev_flat_ip": n_seed,
            "ev_kg_enc": n_kg_supp,
            "ev_kg_dns_unrel": n_kg_unrel,
        },
    )
    return retriever, GraphExpansionService(rg), _TestGroundingAdapter()


def test_b0_f01_mixed_citation_negative_control_and_six_stage_lineage(test_db_session: Session) -> None:
    """Mixed citation on ACCEPTED claim: supporting KG_ONLY promotes to VERIFIED; unrelated KG_ONLY, log_source decorative, and unknown ID do NOT."""
    retriever, graph_svc, grounding = _build_mixed_runtime_setup()
    ticket = _seed_ticket(test_db_session, "MIXED")

    # sel_ip cites FLAT (supports 198.51.100.77), sel_cmd cites BOTH ev_kg_enc (supports CommandLine -EncodedCommand) AND ev_kg_dns_unrel (unrelated DNS indicator!)
    # log_source cites ev_kg_dns_unrel (existing C8 checks globally -> must stay NOT_VERIFIABLE!)
    draft = {
        "title": "PowerShell Encoded Execution and C2",
        "detection_objective": "Detects -EncodedCommand execution with C2 198.51.100.77.",
        "attack_techniques": [],
        "log_source": {
            "category": "process_creation",
            "product": "windows",
            "service": "sysmon",
            "source_evidence_ids": ["ev_kg_dns_unrel"],
        },
        "required_fields": ["DestinationIp", "CommandLine"],
        "selection_conditions": [
            {
                "selection_id": "sel_ip",
                "field": "DestinationIp",
                "operator": "equals",
                "value": "198.51.100.77",
                "evidence_ids": ["ev_flat_ip"],
            },
            {
                "selection_id": "sel_cmd",
                "field": "CommandLine",
                "operator": "contains",
                "value": "-EncodedCommand",
                "evidence_ids": ["ev_kg_enc", "ev_kg_dns_unrel"],
            },
        ],
        "filters": [],
        "condition": "sel_ip and sel_cmd",
        "rationale": "Grounded by flat and KG evidence.",
        "evidence_ids": ["ev_flat_ip", "ev_kg_enc", "ev_kg_dns_unrel"],
        "model_confidence": 0.9,
        "limitations": [],
    }
    svc = GenerationWorkflowService(
        session=test_db_session,
        retriever=retriever,
        graph_service=graph_svc,
        grounding_adapter=grounding,
        llm_provider=FakeLLMProvider([draft]),
    )
    run_dto, rule_dto = svc.run_generation(ticket_id=ticket.id, mode="LIVE_GENERATION")
    assert run_dto.status == "COMPLETED"
    assert rule_dto is not None
    assert run_dto.evidence_lineage_status == "RECORDED"

    lin = run_dto.evidence_lineage
    assert lin["assigned_architecture"] == "KG_ASSISTED"
    assert lin["prospective_evaluation_eligible"] is True
    assert set(lin["SERIALIZED"]["evidence_ids"]) == {"ev_flat_ip", "ev_kg_enc", "ev_kg_dns_unrel"}
    assert lin["CITED"]["unknown_or_invalid_citations"] == []

    # B0-F01 exact mixed-citation enforcement:
    # ev_flat_ip -> VERIFIED (FLAT_ONLY)
    # ev_kg_enc  -> VERIFIED (KG_ONLY, supports sel_cmd)
    # ev_kg_dns_unrel -> MUST NOT promote to VERIFIED despite spec=VERIFIED & sel_cmd=ACCEPTED!
    ver_section = lin["VERIFIED"]
    assert ver_section["by_origin"]["FLAT_ONLY"] == ["ev_flat_ip"]
    assert ver_section["by_origin"]["KG_ONLY"] == ["ev_kg_enc"]
    assert "ev_kg_dns_unrel" not in ver_section["verified_evidence_ids"]
    assert ver_section["unpromoted_evidence_statuses"]["ev_kg_dns_unrel"] == "NOT_SUPPORTING"

    # B0-F09 separated graph-triple ledger
    tr_lin = run_dto.graph_triple_lineage
    assert tr_lin["SERIALIZED"]["count"] > 0
    assert tr_lin["CITED"]["status"] == "NOT_APPLICABLE"
    assert tr_lin["VERIFIED"]["status"] == "NOT_APPLICABLE"

    # ResearchIntegrationTrace + API endpoint readback
    trace = ResearchTraceBuilder(test_db_session).build_trace(run_dto.id)
    assert trace.evidence_lineage_status == "RECORDED"
    assert trace.evidence_lineage["VERIFIED"]["by_origin"]["KG_ONLY"] == ["ev_kg_enc"]
    assert trace.graph_triple_lineage["VERIFIED"]["status"] == "NOT_APPLICABLE"

    app = create_app()
    bind = test_db_session.get_bind()
    app.state.engine = bind
    app.state.session_factory = sessionmaker(autocommit=False, autoflush=False, bind=bind)
    client = TestClient(app)
    resp = client.get(f"/api/v1/generation-runs/{run_dto.id}")
    assert resp.status_code == 200
    body = resp.json()
    assert body["evidence_lineage_status"] == "RECORDED"
    assert body["evidence_lineage"]["VERIFIED"]["by_origin"]["KG_ONLY"] == ["ev_kg_enc"]


def test_b0_f01_unknown_and_omitted_citations_rejected_not_promoted(test_db_session: Session) -> None:
    """Citations to unknown IDs are tracked separately and never promoted."""
    retriever, graph_svc, grounding = _build_mixed_runtime_setup()
    ticket = _seed_ticket(test_db_session, "UNK")
    draft = {
        "title": "Unknown Citation Rule",
        "detection_objective": "Detect powershell.exe.",
        "attack_techniques": [],
        "log_source": {"category": "process_creation", "product": "windows", "source_evidence_ids": []},
        "required_fields": ["Image"],
        "selection_conditions": [
            {
                "selection_id": "sel_1",
                "field": "Image",
                "operator": "endswith",
                "value": "\\powershell.exe",
                "evidence_ids": ["ev_unknown_999"],
            }
        ],
        "filters": [],
        "condition": "sel_1",
        "rationale": "Test",
        "evidence_ids": ["ev_unknown_999"],
        "model_confidence": 0.5,
        "limitations": [],
    }
    svc = GenerationWorkflowService(
        session=test_db_session,
        retriever=retriever,
        graph_service=graph_svc,
        grounding_adapter=grounding,
        llm_provider=FakeLLMProvider([draft]),
    )
    run_dto, _ = svc.run_generation(ticket_id=ticket.id, mode="LIVE_GENERATION")
    assert run_dto.status == "FAILED"
    lin = run_dto.evidence_lineage
    assert lin["CITED"]["unknown_or_invalid_citations"] == ["ev_unknown_999"]
    assert lin["VERIFIED"]["verified_evidence_ids"] == []
    assert lin["VERIFIED"]["unpromoted_evidence_statuses"]["ev_unknown_999"] == "UNTRACEABLE"


def test_b0_f02_b0_f08_provider_failure_preserves_serialization_and_parse_rejection_semantics(
    test_db_session: Session,
) -> None:
    """Provider failure preserves Stage 8 serialized prompt evidence & marks CITED/VERIFIED NOT_REACHED; malformed JSON marks DRAFT_PARSE_REJECTED."""
    retriever, graph_svc, grounding = _build_mixed_runtime_setup()
    t1 = _seed_ticket(test_db_session, "PROVFAIL")

    class _FailingProvider:
        model = "fake-failing-model"

        def generate(self, system_prompt: str, user_prompt: str, response_schema=None):
            raise RuntimeError("Simulated provider transport timeout")

    svc_fail = GenerationWorkflowService(
        session=test_db_session,
        retriever=retriever,
        graph_service=graph_svc,
        grounding_adapter=grounding,
        llm_provider=_FailingProvider(),
    )
    dto_fail, _ = svc_fail.run_generation(ticket_id=t1.id, mode="LIVE_GENERATION")
    assert dto_fail.status == "FAILED"
    assert dto_fail.current_stage == "DRAFT_GENERATED"
    steps_fail = {s.stage_name: s for s in dto_fail.steps}
    assert steps_fail["DRAFT_GENERATED"].step_metadata["prompt_capture_status"] == "CAPTURED_BEFORE_PROVIDER_FAILURE"
    assert len(steps_fail["DRAFT_GENERATED"].step_metadata["prompt_injected_evidence_ids"]) == 3
    assert dto_fail.evidence_lineage["stage_statuses"]["SERIALIZED"] == "VERIFIED"
    assert dto_fail.evidence_lineage["stage_statuses"]["CITED"] == "NOT_REACHED"
    assert dto_fail.evidence_lineage["stage_statuses"]["VERIFIED"] == "NOT_REACHED"

    # Malformed draft JSON -> DRAFT_PARSE_REJECTED (not 0 valid citations)
    t2 = _seed_ticket(test_db_session, "PARSEREJ")
    svc_parse = GenerationWorkflowService(
        session=test_db_session,
        retriever=retriever,
        graph_service=graph_svc,
        grounding_adapter=grounding,
        llm_provider=FakeLLMProvider(["NOT_VALID_JSON{{{"]),
    )
    dto_parse, _ = svc_parse.run_generation(ticket_id=t2.id, mode="LIVE_GENERATION")
    assert dto_parse.status == "FAILED"
    assert dto_parse.evidence_lineage["CITED"]["citation_status"] == "DRAFT_PARSE_REJECTED"
    assert dto_parse.evidence_lineage["stage_statuses"]["SERIALIZED"] == "VERIFIED"


def test_b0_f03_b0_f04_scenario_ineligibility_and_sequential_concurrent_isolation(
    test_db_session: Session,
) -> None:
    """Scenario-tainted graph marks prospective_evaluation_eligible=False; KG<->FLAT sequential and concurrent isolation show zero bleed."""
    retriever, graph_scn, grounding = _build_mixed_runtime_setup(include_scenario_node=True)
    t_scn = _seed_ticket(test_db_session, "SCNTGT")
    svc_scn = GenerationWorkflowService(
        session=test_db_session,
        retriever=retriever,
        graph_service=graph_scn,
        grounding_adapter=grounding,
        llm_provider=FakeLLMProvider(['{"title":"x","detection_objective":"x","log_source":{"category":"network_connection","product":"windows"},"required_fields":["DestinationIp"],"selection_conditions":[{"selection_id":"s1","field":"DestinationIp","operator":"equals","value":"198.51.100.77","evidence_ids":["ev_flat_ip"]}],"condition":"s1","rationale":"x","evidence_ids":["ev_flat_ip"]}']),
    )
    dto_scn, _ = svc_scn.run_generation(ticket_id=t_scn.id, mode="LIVE_GENERATION")
    steps_scn = {s.stage_name: s for s in dto_scn.steps}
    assert steps_scn["KG_COMPLETED"].step_metadata["prospective_evaluation_eligible"] is False
    assert steps_scn["KG_COMPLETED"].step_metadata["blocked_stats"]["blocked_cross_scenario"] >= 1

    # Sequential KG -> FLAT -> KG -> FLAT using shared clean singletons
    _, graph_clean, _ = _build_mixed_runtime_setup(include_scenario_node=False)
    shared_ret = retriever
    shared_graph = graph_clean
    valid_flat_draft = json.dumps({
        "title": "C2 IP Rule",
        "detection_objective": "Detect 198.51.100.77",
        "attack_techniques": [],
        "log_source": {"category": "network_connection", "product": "windows", "source_evidence_ids": []},
        "required_fields": ["DestinationIp"],
        "selection_conditions": [
            {"selection_id": "s1", "field": "DestinationIp", "operator": "equals", "value": "198.51.100.77", "evidence_ids": ["ev_flat_ip"]}
        ],
        "filters": [],
        "condition": "s1",
        "rationale": "x",
        "evidence_ids": ["ev_flat_ip"],
    })
    t_pair = _seed_ticket(test_db_session, "PAIR")
    dto_kg = GenerationWorkflowService(
        session=test_db_session,
        retriever=shared_ret,
        graph_service=shared_graph,
        grounding_adapter=grounding,
        llm_provider=FakeLLMProvider([valid_flat_draft]),
    ).run_generation(ticket_id=t_pair.id, mode="LIVE_GENERATION")[0]

    dto_flat = GenerationWorkflowService(
        session=test_db_session,
        retriever=shared_ret,
        graph_service=None,
        grounding_adapter=grounding,
        llm_provider=FakeLLMProvider([valid_flat_draft]),
    ).run_generation(ticket_id=t_pair.id, mode="LIVE_GENERATION")[0]

    assert dto_kg.generation_architecture == "KG_ASSISTED"
    assert dto_flat.generation_architecture == "FLAT_RETRIEVAL_NO_KG"
    assert dto_flat.evidence_lineage["SERIALIZED"]["by_origin"]["KG_ONLY"] == []
    assert dto_flat.graph_triple_lineage["SERIALIZED"]["count"] == 0

    # Concurrent repeated isolation test using independent thread-local SQLite files
    bind_url = str(test_db_session.get_bind().url)
    # Concurrent isolation on separate in-memory DBs verifying shared retriever & graph_service thread safety
    def _worker(idx: int) -> tuple[str, int, int]:
        eng = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
        Base.metadata.create_all(eng)
        sess = sessionmaker(bind=eng)()
        tk = _seed_ticket(sess, f"PAR{idx}")
        use_kg = (idx % 2 == 0)
        d, _ = GenerationWorkflowService(
            session=sess,
            retriever=shared_ret,
            graph_service=shared_graph if use_kg else None,
            grounding_adapter=grounding,
            llm_provider=FakeLLMProvider([valid_flat_draft]),
        ).run_generation(ticket_id=tk.id, mode="LIVE_GENERATION")
        ser_kg = len(d.evidence_lineage["SERIALIZED"]["by_origin"]["KG_ONLY"])
        ser_tr = d.graph_triple_lineage["SERIALIZED"]["count"]
        sess.close()
        return d.generation_architecture, ser_kg, ser_tr

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(_worker, range(6)))
    for idx, (arch, skg, strp) in enumerate(results):
        if idx % 2 == 0:
            assert arch == "KG_ASSISTED" and skg >= 1 and strp >= 1
        else:
            assert arch == "FLAT_RETRIEVAL_NO_KG" and skg == 0 and strp == 0


def test_b0_f08_nc5_legacy_missing_metadata_not_coerced_to_zero(test_db_session: Session) -> None:
    """Legacy DB rows missing lineage keys serialize strictly as NOT_RECORDED / None without backfill."""
    tk = _seed_ticket(test_db_session, "LEGACY")
    run_rec = GenerationRunRecord(
        id=str(uuid.uuid4()),
        ticket_id=tk.id,
        mode="LIVE_GENERATION",
        status="COMPLETED",
        current_stage="RULE_READY",
        research_checkpoint="f38dd00",
        generation_architecture="KG_ASSISTED",
        started_at=datetime.now(timezone.utc),
        completed_at=datetime.now(timezone.utc),
    )
    test_db_session.add(run_rec)
    test_db_session.flush()
    test_db_session.add(
        GenerationStepRecord(
            id=str(uuid.uuid4()),
            generation_run_id=run_rec.id,
            stage_name="CONTEXT_BUILT",
            step_order=7,
            status="SUCCESS",
            execution_mode="EXECUTED",
            step_metadata={"evidence_items_count": 5},  # Historical step without kg_triples_injected_count or lineage
        )
    )
    test_db_session.commit()

    dto = GenerationRunDTO.from_record(run_rec, steps=run_rec.steps)
    assert dto.evidence_lineage_status == "NOT_RECORDED"
    assert dto.evidence_lineage is None
    assert dto.graph_triple_lineage is None

    trace = ResearchTraceBuilder(test_db_session).build_trace(run_rec.id)
    assert trace.evidence_lineage_status == "NOT_RECORDED"
    assert trace.evidence_lineage is None
    assert trace.context.kg_triples_injected_count is None
    assert trace.context.kg_prompt_injection_status == "KG_PROMPT_INJECTION_NOT_RECORDED"


def test_b0_f02_b0_f06_post_dispatch_failure_vs_pre_dispatch_and_empty_graph_kg_arm(
    test_db_session: Session,
) -> None:
    """Post-dispatch Gemini HTTP 500 preserves MOCKED_EXTERNAL_TRANSPORT + SERIALIZED prompt; empty KG preserves assigned KG_ASSISTED arm with genuine 0 exposure."""
    import httpx
    from backend.detection_spec.gemini_provider import GeminiProvider
    from backend.detection_spec.detection_spec_service import DetectionSpecificationService
    from backend.detection_spec.context_assembler import DetectionContextAssembler
    from backend.fusion.evidence_fusion_service import EvidenceFusionService
    from backend.tickets.enrichment.ticket_enrichment_service import TicketEnrichmentService
    from backend.tickets.ticket_ingestion_service import TicketIngestionService
    from backend.tickets.ticket_models import RawSecurityTicketInput

    # 1. Empty graph in KG_ASSISTED arm preserves assigned arm while yielding genuine 0 KG exposure
    retriever, _, grounding = _build_mixed_runtime_setup()
    empty_rg = RuntimeKnowledgeGraph(nodes={}, edges={})
    empty_kg_svc = GraphExpansionService(empty_rg)
    tk = _seed_ticket(test_db_session, "EMPTYKG")

    # Mock Gemini HTTP 500 post-dispatch failure via GenerationWorkflowService
    def _err_500_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, json={"error": {"message": "Upstream 500"}})

    gem_500 = GeminiProvider(
        api_key="AIza_fake_offline_key_500",
        model="gemini-2.5-flash",
        live_enabled=True,
        max_retries=0,
        client=httpx.Client(transport=httpx.MockTransport(_err_500_handler)),
    )
    dto_500, _ = GenerationWorkflowService(
        session=test_db_session,
        retriever=retriever,
        graph_service=empty_kg_svc,
        grounding_adapter=grounding,
        llm_provider=gem_500,
    ).run_generation(ticket_id=tk.id, mode="LIVE_GENERATION")

    assert dto_500.status == "FAILED"
    assert dto_500.generation_architecture == "KG_ASSISTED"  # Preserved assigned arm
    assert dto_500.llm_provenance["execution_origin"] == "MOCKED_EXTERNAL_TRANSPORT"
    assert dto_500.llm_provenance["execution_origin"] != "PRE_DISPATCH_CONFIG_ERROR"
    assert dto_500.llm_provenance["actual_external_dispatch_count"] == 0
    assert dto_500.llm_provenance["external_execution_verified"] is False
    assert dto_500.evidence_lineage["SERIALIZED"]["by_origin"]["KG_ONLY"] == []
    assert dto_500.graph_triple_lineage["SERIALIZED"]["count"] == 0
    assert dto_500.evidence_lineage["stage_statuses"]["SERIALIZED"] == "VERIFIED"
    assert dto_500.evidence_lineage["stage_statuses"]["CITED"] == "NOT_REACHED"

    # 2. Separate primary & repair invocation IDs when max_repair_attempts=1 on DetectionSpecificationService
    n_tk = TicketIngestionService().ingest(
        RawSecurityTicketInput(source="analyst_manual", page_title="t", raw_text="C2 198.51.100.77", severity="high")
    )
    e_tk = TicketEnrichmentService().enrich(n_tk)
    ret_res = retriever.retrieve_for_ticket(e_tk)
    bundle = EvidenceFusionService().fuse(ticket=e_tk, flat_results=ret_res)
    grounding.apply_grounding(bundle, e_tk)

    invalid_field_draft = {
        "title": "Bad Field Draft",
        "detection_objective": "Detect C2",
        "attack_techniques": [],
        "log_source": {"category": "network_connection", "product": "windows", "source_evidence_ids": []},
        "required_fields": ["UnknownFieldXYZ"],
        "selection_conditions": [
            {"selection_id": "s1", "field": "UnknownFieldXYZ", "operator": "equals", "value": "198.51.100.77", "evidence_ids": ["ev_flat_ip"]}
        ],
        "filters": [],
        "condition": "s1",
        "rationale": "x",
        "evidence_ids": ["ev_flat_ip"],
    }
    valid_repair_draft = {
        "title": "Repaired C2 Rule",
        "detection_objective": "Detect 198.51.100.77",
        "attack_techniques": [],
        "log_source": {"category": "network_connection", "product": "windows", "source_evidence_ids": []},
        "required_fields": ["DestinationIp"],
        "selection_conditions": [
            {"selection_id": "s1", "field": "DestinationIp", "operator": "equals", "value": "198.51.100.77", "evidence_ids": ["ev_flat_ip"]}
        ],
        "filters": [],
        "condition": "s1",
        "rationale": "x",
        "evidence_ids": ["ev_flat_ip"],
    }
    spec_res = DetectionSpecificationService(
        provider=FakeLLMProvider([invalid_field_draft, valid_repair_draft])
    ).generate_specification(
        ticket=e_tk,
        bundle=bundle,
        max_repair_attempts=1,
        generation_run_id="run-rep-1",
        invocation_id="prim-inv-001",
    )
    assert spec_res.repair_attempted is True
    assert spec_res.provider_telemetry.invocation_id == "prim-inv-001"
    assert spec_res.repair_provider_telemetry.invocation_id != "prim-inv-001"
    assert spec_res.repair_provider_telemetry.invocation_purpose == "REPAIR_DRAFT"
