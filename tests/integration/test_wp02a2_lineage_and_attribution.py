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


def test_r1_03_fail_closed_attribution_negative_controls_and_repair_invocation_binding(
    test_db_session: Session,
) -> None:
    """R1-03 & R1-04: Missing/defaulted/mismatched serialization, invocation, provenance, origin, or support records cannot promote VERIFIED."""
    from backend.detection_spec.context_assembler import DetectionContextAssembler
    from backend.detection_spec.detection_spec_validator import DetectionSpecValidator
    from backend.detection_spec.detection_spec_models import (
        DetectionLogSource,
        DetectionSelection,
        DetectionSpecification,
        ValidationStatus,
    )
    from backend.fusion.evidence_fusion_service import EvidenceFusionService
    from backend.tickets.enrichment.ticket_enrichment_service import TicketEnrichmentService
    from backend.tickets.ticket_ingestion_service import TicketIngestionService
    from backend.tickets.ticket_models import RawSecurityTicketInput

    retriever, kg_svc, grounding = _build_mixed_runtime_setup()
    n_tk = TicketIngestionService().ingest(
        RawSecurityTicketInput(source="analyst_manual", page_title="t", raw_text="C2 198.51.100.77", severity="high")
    )
    e_tk = TicketEnrichmentService().enrich(n_tk)
    ret_res = retriever.retrieve_for_ticket(e_tk)
    kg_res = kg_svc.expand(e_tk, seed_evidence_ids=[r.evidence_id for r in ret_res[:1]])
    bundle = EvidenceFusionService().fuse(
        ticket=e_tk,
        flat_results=ret_res,
        graph_expansion=kg_res,
        expansion_stats=kg_res.expansion_stats,
    )
    grounding.apply_grounding(bundle, e_tk)
    ctx = DetectionContextAssembler().assemble(e_tk, bundle)

    spec = DetectionSpecification(
        spec_version="1.0",
        ticket_id=e_tk.ticket_id,
        evidence_bundle_id=bundle.bundle_id,
        title="Fail-Closed Attribution Test Rule",
        detection_objective="Detect C2 IP and PowerShell command",
        attack_techniques=[],
        log_source=DetectionLogSource(category="network_connection", product="windows", source_evidence_ids=["ev_flat_ip"]),
        required_fields=["DestinationIp"],
        selection_conditions=[
            DetectionSelection(
                selection_id="sel_1",
                field="DestinationIp",
                operator="equals",
                value="198.51.100.77",
                evidence_ids=["ev_flat_ip"],
            )
        ],
        filters=[],
        condition="sel_1",
        rationale="r",
        evidence_ids=["ev_flat_ip"],
    )
    validator = DetectionSpecValidator()
    val_status, _, _, field_decisions = validator.validate_detailed(spec, ctx)
    assert val_status == ValidationStatus.VERIFIED
    traces = list(validator.last_validation_telemetry.get("criterion_traces", []))

    # NC-1: serialized_evidence_ids=None MUST NOT promote
    a_none_ser = DetectionSpecValidator.build_evidence_claim_attribution(
        spec=spec,
        context=ctx,
        validation_status=val_status,
        field_decisions=field_decisions,
        criterion_traces=traces,
        serialized_evidence_ids=None,
        serialized_invocation_id="inv-1",
        provenance_requirements_satisfied=True,
    )
    assert a_none_ser["verified_evidence_ids"] == []
    assert a_none_ser["unpromoted_evidence_statuses"]["ev_flat_ip"] == "UNTRACEABLE"

    # NC-2: serialized_invocation_id=None MUST NOT promote
    a_none_inv = DetectionSpecValidator.build_evidence_claim_attribution(
        spec=spec,
        context=ctx,
        validation_status=val_status,
        field_decisions=field_decisions,
        criterion_traces=traces,
        serialized_evidence_ids={"ev_flat_ip"},
        serialized_invocation_id=None,
        provenance_requirements_satisfied=True,
    )
    assert a_none_inv["verified_evidence_ids"] == []
    assert a_none_inv["unpromoted_evidence_statuses"]["ev_flat_ip"] == "UNTRACEABLE"

    # NC-3: Default provenance_requirements_satisfied (omitted -> False) MUST NOT promote
    a_default_prov = DetectionSpecValidator.build_evidence_claim_attribution(
        spec=spec,
        context=ctx,
        validation_status=val_status,
        field_decisions=field_decisions,
        criterion_traces=traces,
        serialized_evidence_ids={"ev_flat_ip"},
        serialized_invocation_id="inv-1",
        expected_invocation_id="inv-1",
    )
    assert a_default_prov["provenance_requirements_satisfied"] is False
    assert a_default_prov["verified_evidence_ids"] == []
    assert a_default_prov["unpromoted_evidence_statuses"]["ev_flat_ip"] == "PROVENANCE_NOT_SATISFIED"

    # NC-4: Conflicting evidence origin & missing origin MUST NOT promote
    a_conflict_orig = DetectionSpecValidator.build_evidence_claim_attribution(
        spec=spec,
        context=ctx,
        validation_status=val_status,
        field_decisions=field_decisions,
        criterion_traces=traces,
        evidence_origin_map={"ev_flat_ip": "KG_ONLY"},  # conflicts with context candidate_origin=FLAT
        serialized_evidence_ids={"ev_flat_ip"},
        serialized_invocation_id="inv-1",
        expected_invocation_id="inv-1",
        provenance_requirements_satisfied=True,
    )
    assert a_conflict_orig["verified_evidence_ids"] == []
    assert a_conflict_orig["evidence_verdicts"]["ev_flat_ip"]["origin_conflict"] is True
    assert a_conflict_orig["unpromoted_evidence_statuses"]["ev_flat_ip"] == "NOT_VERIFIABLE"

    # NC-5: Different invocation ID MUST NOT promote
    a_mismatch_inv = DetectionSpecValidator.build_evidence_claim_attribution(
        spec=spec,
        context=ctx,
        validation_status=val_status,
        field_decisions=field_decisions,
        criterion_traces=traces,
        serialized_evidence_ids={"ev_flat_ip"},
        serialized_invocation_id="inv-other",
        expected_invocation_id="inv-expected",
        provenance_requirements_satisfied=True,
    )
    assert a_mismatch_inv["verified_evidence_ids"] == []
    assert a_mismatch_inv["unpromoted_evidence_statuses"]["ev_flat_ip"] == "UNTRACEABLE"

    # NC-6: Missing per_evidence_support records MUST NOT promote
    stripped_decisions = [
        {k: v for k, v in d.items() if k != "per_evidence_support"} for d in field_decisions
    ]
    a_no_support = DetectionSpecValidator.build_evidence_claim_attribution(
        spec=spec,
        context=ctx,
        validation_status=val_status,
        field_decisions=stripped_decisions,
        criterion_traces=traces,
        serialized_evidence_ids={"ev_flat_ip"},
        serialized_invocation_id="inv-1",
        expected_invocation_id="inv-1",
        provenance_requirements_satisfied=True,
    )
    assert a_no_support["verified_evidence_ids"] == []
    assert a_no_support["unpromoted_evidence_statuses"]["ev_flat_ip"] == "NOT_VERIFIABLE"

    # NC-7: Positive control with all 6 conditions satisfied DOES promote ev_flat_ip
    a_ok = DetectionSpecValidator.build_evidence_claim_attribution(
        spec=spec,
        context=ctx,
        validation_status=val_status,
        field_decisions=field_decisions,
        criterion_traces=traces,
        serialized_evidence_ids={"ev_flat_ip"},
        serialized_invocation_id="inv-1",
        expected_invocation_id="inv-1",
        provenance_requirements_satisfied=True,
    )
    assert a_ok["verified_evidence_ids"] == ["ev_flat_ip"]
    assert a_ok["verified_evidence_ids_by_origin"]["FLAT_ONLY"] == ["ev_flat_ip"]

    # NC-8: End-to-end GenerationWorkflowService binds repair invocation when repair replaces spec, and keeps primary when repair fails parse
    class _RepairWorkflowService(GenerationWorkflowService):
        pass

    tk_rep = _seed_ticket(test_db_session, "REP-BIND")
    from unittest.mock import patch
    from backend.detection_spec.detection_spec_service import DetectionSpecificationService

    invalid_primary = {
        "title": "Primary Invalid",
        "detection_objective": "Detect C2",
        "attack_techniques": [],
        "log_source": {"category": "network_connection", "product": "windows", "source_evidence_ids": []},
        "required_fields": ["UnknownFieldXYZ"],
        "selection_conditions": [
            {"selection_id": "s1", "field": "UnknownFieldXYZ", "operator": "equals", "value": "198.51.100.77", "evidence_ids": ["ev_flat_ip"]}
        ],
        "filters": [],
        "condition": "s1",
        "rationale": "r",
        "evidence_ids": ["ev_flat_ip"],
    }
    valid_repair = {
        "title": "Repaired Valid Rule",
        "detection_objective": "Detect 198.51.100.77",
        "attack_techniques": [],
        "log_source": {"category": "network_connection", "product": "windows", "source_evidence_ids": []},
        "required_fields": ["DestinationIp"],
        "selection_conditions": [
            {"selection_id": "s1", "field": "DestinationIp", "operator": "equals", "value": "198.51.100.77", "evidence_ids": ["ev_flat_ip"]}
        ],
        "filters": [],
        "condition": "s1",
        "rationale": "r",
        "evidence_ids": ["ev_flat_ip"],
    }
    orig_gen_spec = DetectionSpecificationService.generate_specification

    def _force_one_repair(self, *args, **kwargs):
        kwargs["max_repair_attempts"] = 1
        return orig_gen_spec(self, *args, **kwargs)

    with patch.object(DetectionSpecificationService, "generate_specification", _force_one_repair):
        dto_rep, _ = _RepairWorkflowService(
            session=test_db_session,
            retriever=retriever,
            graph_service=kg_svc,
            grounding_adapter=grounding,
            llm_provider=FakeLLMProvider([invalid_primary, valid_repair]),
        ).run_generation(ticket_id=tk_rep.id, mode="LIVE_GENERATION")

    assert dto_rep.status == "COMPLETED"
    steps_rep = {s.stage_name: s for s in dto_rep.steps}
    d_meta = steps_rep["DRAFT_GENERATED"].step_metadata
    s_meta = steps_rep["SPEC_VERIFIED"].step_metadata
    assert d_meta["active_invocation_source"] == "REPAIR_DRAFT"
    assert d_meta["active_invocation_id"] != d_meta["invocation_id"]
    assert d_meta["prompt_construction_status"] == "CONSTRUCTED"
    assert d_meta["prompt_serialization_status"] == "VERIFIED"
    assert d_meta["envelope_verification_status"] == "NOT_EXERCISED_IN_WORKFLOW"
    assert d_meta["external_execution_status"] == "NOT_VERIFIED_EXTERNAL"
    assert s_meta["claim_attribution_result"]["serialized_invocation_id"] == d_meta["active_invocation_id"]
    assert dto_rep.evidence_lineage["invocations"]["active_invocation_source"] == "REPAIR_DRAFT"
    assert dto_rep.evidence_lineage["invocations"]["repair"]["replaced_primary_spec"] is True
    assert dto_rep.evidence_lineage["invocations"]["primary"]["citation_status"] == "SUPERSEDED_BY_REPAIR"

    # NC-9: When repair returns malformed JSON and primary draft is kept, attribution stays bound to PRIMARY invocation!
    tk_rep_fail = _seed_ticket(test_db_session, "REP-KEEP-PRIM")
    with patch.object(DetectionSpecificationService, "generate_specification", _force_one_repair):
        dto_rep_keep, _ = _RepairWorkflowService(
            session=test_db_session,
            retriever=retriever,
            graph_service=kg_svc,
            grounding_adapter=grounding,
            llm_provider=FakeLLMProvider([invalid_primary, "{not valid repair json"]),
        ).run_generation(ticket_id=tk_rep_fail.id, mode="LIVE_GENERATION")

    assert dto_rep_keep.status == "FAILED"  # NEEDS_REVISION fails hard gate
    d_keep_meta = {s.stage_name: s for s in dto_rep_keep.steps}["DRAFT_GENERATED"].step_metadata
    s_keep_meta = {s.stage_name: s for s in dto_rep_keep.steps}["SPEC_VERIFIED"].step_metadata
    assert d_keep_meta["active_invocation_source"] == "PRIMARY_DRAFT"
    assert d_keep_meta["active_invocation_id"] == d_keep_meta["invocation_id"]
    assert s_keep_meta["claim_attribution_result"]["serialized_invocation_id"] == d_keep_meta["invocation_id"]
    assert s_keep_meta["claim_attribution_result"]["verified_evidence_ids"] == []
    assert dto_rep_keep.evidence_lineage["invocations"]["active_invocation_source"] == "PRIMARY_DRAFT"
    assert dto_rep_keep.evidence_lineage["invocations"]["repair"]["replaced_primary_spec"] is False

    # NC-10: Missing origin (UNKNOWN_ORIGIN) MUST NOT promote even when all other fields hold
    ctx_unknown_orig = ctx.model_copy(deep=True)
    ctx_unknown_orig.evidence_items[0].candidate_origin = None
    a_unk_orig = DetectionSpecValidator.build_evidence_claim_attribution(
        spec=spec,
        context=ctx_unknown_orig,
        validation_status=val_status,
        field_decisions=field_decisions,
        criterion_traces=traces,
        evidence_origin_map=None,
        serialized_evidence_ids={"ev_flat_ip"},
        serialized_invocation_id="inv-1",
        expected_invocation_id="inv-1",
        provenance_requirements_satisfied=True,
    )
    assert a_unk_orig["verified_evidence_ids"] == []
    assert a_unk_orig["unpromoted_evidence_statuses"]["ev_flat_ip"] == "NOT_VERIFIABLE"


def test_r1_02_version_aware_b1_ablation_and_zero_contribution_contract(
    test_db_session: Session,
) -> None:
    """R1-02: Separate version-aware B1 regression tests replacing silent assumptions about 0-KG legacy behavior."""
    from pathlib import Path
    from backend.application.integration.research_runtime_factory import ResearchRuntimeFactory
    from backend.application.research_trace.ablation_runner import AblationRunner
    from scripts.security_event_adapter import SimulatorEvent, adapt_event_to_ticket_request
    from tests.integration.conftest import ControlledTestLLMProvider

    repo_root = ResearchRuntimeFactory.resolve_repo_root()
    fixture_path = repo_root / "scripts" / "fixtures" / "security_events" / "case_01_powershell_encoded.json"
    event_dict = json.loads(fixture_path.read_text(encoding="utf-8"))
    sim_event = SimulatorEvent.from_dict(event_dict)
    ticket_req = adapt_event_to_ticket_request(sim_event, ticket_id="TICKET-R1-02-B1-AWARE")

    tk = SecurityTicketRecord(
        id="ticket-r1-02-aware-001",
        ticket_id=ticket_req["ticket_id"],
        title=ticket_req["title"],
        severity=ticket_req["severity"],
        status="INGESTED",
        raw_content=ticket_req["raw_content"],
        raw_hash=hashlib.sha256(ticket_req["raw_content"].encode("utf-8")).hexdigest(),
        observables=[],
        quality_gate_result={},
    )
    test_db_session.add(tk)
    test_db_session.commit()

    runner = AblationRunner(
        session=test_db_session,
        llm_provider=ControlledTestLLMProvider(model_identifier="controlled-deterministic-v1"),
    )
    cmp = runner.run_ablation(tk, experiment_id="EXP-R1-02-VERSION-AWARE")
    diff = cmp.evidence_difference
    trace_flat = runner.trace_service.build_trace(cmp.flat_run_id)
    trace_kg = runner.trace_service.build_trace(cmp.kg_run_id)

    # 1. Identical upstream flat retrieval
    assert diff["upstream_retrieval_identical"] is True
    assert [i.evidence_id for i in trace_flat.retrieval.evidence_items] == [
        i.evidence_id for i in trace_kg.retrieval.evidence_items
    ]
    # 2. Zero KG contamination in FLAT arm
    assert cmp.flat_metrics.kg_candidate_count == 0
    assert cmp.flat_metrics.kg_path_count == 0
    assert trace_flat.context.kg_triples_injected_count == 0
    assert trace_flat.graph_triple_lineage["SERIALIZED"]["count"] == 0
    # 3. Legitimate KG-only evidence discovery and bounded serialized triple accounting in KG arm.
    # NOTE (WP02A.3-B1 W3 reconciliation): Once cmd.exe and powershell.exe are accurately extracted
    # as executable_name observables instead of rejected as invalid domains, ExactMatch+RRF lifts all
    # top-10 FLAT items above 0.41, outranking 2-hop KG_ONLY candidates (0.341) on case_01 at top_k=10.
    # Because those 2-hop KG_ONLY items fall below top_k=10, their edges are filtered as
    # DISCONNECTED_GRAPH_EDGE relative to the top-10 anchors while KG_ONLY discovery (>=13 candidates,
    # 40 candidates/35 paths) still executes deterministically.
    assert len(trace_kg.evidence_lineage["DISCOVERED"]["by_origin"]["KG_ONLY"]) >= 1
    assert diff["delta_kg_candidates"] >= 1
    assert diff["delta_kg_paths"] >= 1
    assert trace_kg.evidence_lineage["SERIALIZED"]["verification_status"] == "VERIFIED"

    # Also prove genuine 1-hop KG_ONLY admission into SELECTED + serialized triple injection
    # when a 1-hop connected graph node enters an open fusion slot.
    import hashlib as _hl
    from backend.application.integration.research_runtime_factory import ResearchRuntimeContainer
    from backend.services.bm25_retriever import BM25Retriever
    from backend.services.exact_match_retriever import ExactMatchRetriever
    from backend.services.hybrid_retrieval_service import HybridRetrievalService

    kg_only_tk = SecurityTicketRecord(
        id="ticket-r1-02-kg-admit",
        ticket_id="TICKET-R1-02-KG-ADMIT",
        title="Opaque Alert PowerShell",
        severity="medium",
        status="INGESTED",
        raw_content='Process creation observed: token zzz_alpha_omega_991 image=powershell.exe command_line="powershell.exe -EncodedCommand AAA".',
        raw_hash=_hl.sha256(b"Opaque").hexdigest(),
        observables=[],
        quality_gate_result={},
    )
    test_db_session.add(kg_only_tk)
    test_db_session.commit()
    seed_rec = UnifiedEvidenceRecord(
        evidence_id="ev-seed-flat-1",
        source=EvidenceSource.MITRE_ATTACK,
        evidence_type=EvidenceType.DETECTION,
        evidence_role=EvidenceRole.REFERENCE_KNOWLEDGE,
        raw_value="zzz_alpha_omega_991",
        normalized_value="zzz_alpha_omega_991",
        context="Host activity token zzz_alpha_omega_991 observed.",
        provenance=_ev_prov(),
    )
    bg1 = UnifiedEvidenceRecord(
        evidence_id="ev-bg-1",
        source=EvidenceSource.MITRE_ATTACK,
        evidence_type=EvidenceType.DETECTION,
        evidence_role=EvidenceRole.REFERENCE_KNOWLEDGE,
        raw_value="unrelated_dns_telemetry_alpha",
        normalized_value="unrelated_dns_telemetry_alpha",
        context="Background unrelated telemetry alpha.",
        provenance=_ev_prov(),
    )
    bg2 = UnifiedEvidenceRecord(
        evidence_id="ev-bg-2",
        source=EvidenceSource.MITRE_ATTACK,
        evidence_type=EvidenceType.DETECTION,
        evidence_role=EvidenceRole.REFERENCE_KNOWLEDGE,
        raw_value="unrelated_registry_telemetry_beta",
        normalized_value="unrelated_registry_telemetry_beta",
        context="Background unrelated telemetry beta.",
        provenance=_ev_prov(),
    )
    class _NoopDense:
        def retrieve(self, *args, **kwargs):
            return []

    admit_retriever = HybridRetrievalService(
        exact_retriever=ExactMatchRetriever([seed_rec, bg1, bg2]),
        bm25_retriever=BM25Retriever([seed_rec, bg1, bg2]),
        dense_retriever=_NoopDense(),
        enforce_runtime_isolation=True,
    )
    n_admit_seed = EvidenceNode(
        node_id="evidence:ev-seed-flat-1",
        evidence_id="ev-seed-flat-1",
        evidence_type="detection",
        evidence_role="reference_knowledge",
        raw_value="zzz_alpha_omega_991",
        normalized_value="zzz_alpha_omega_991",
        context="Host activity token zzz_alpha_omega_991 observed.",
        source="mitre_attack",
    )
    n_admit_ent = CanonicalEntityNode(
        node_id="entity:tool:powershell_admit",
        canonical_entity_id="tool:powershell_admit",
        entity_type="tool",
        canonical_value="powershell.exe",
        display_name="PowerShell",
        resolution_strength="DETERMINISTIC",
    )
    n_admit_kg = EvidenceNode(
        node_id="evidence:ev-kg-admit-only",
        evidence_id="ev-kg-admit-only",
        evidence_type="detection",
        evidence_role="reference_knowledge",
        raw_value="powershell.exe -EncodedCommand",
        normalized_value="powershell.exe",
        context="CommandLine uses -EncodedCommand with powershell.exe",
        source="mitre_attack",
    )
    custom_nodes: Dict[str, Any] = {
        n_admit_seed.node_id: n_admit_seed,
        n_admit_ent.node_id: n_admit_ent,
        n_admit_kg.node_id: n_admit_kg,
    }
    e_admit_1 = KGEdge(
        edge_id="edge-kg-admit-1",
        source_id=n_admit_seed.node_id,
        target_id=n_admit_ent.node_id,
        relation_type=RelationType.EVIDENCE_REFERS_TO,
        graph_scope=GraphScope.OPERATIONAL,
        confidence=1.0,
        confidence_tier=EdgeConfidenceTier.DETERMINISTIC,
        provenance=_prov("r1_02a"),
    )
    e_admit_2 = KGEdge(
        edge_id="edge-kg-admit-2",
        source_id=n_admit_kg.node_id,
        target_id=n_admit_ent.node_id,
        relation_type=RelationType.EVIDENCE_REFERS_TO,
        graph_scope=GraphScope.OPERATIONAL,
        confidence=1.0,
        confidence_tier=EdgeConfidenceTier.DETERMINISTIC,
        provenance=_prov("r1_02b"),
    )
    custom_edges: Dict[str, Any] = {e_admit_1.edge_id: e_admit_1, e_admit_2.edge_id: e_admit_2}
    custom_out: Dict[str, List[KGEdge]] = {
        n_admit_seed.node_id: [e_admit_1],
        n_admit_kg.node_id: [e_admit_2],
    }
    custom_in: Dict[str, List[KGEdge]] = {
        n_admit_ent.node_id: [e_admit_1, e_admit_2],
    }

    admit_rt = ResearchRuntimeContainer(
        retriever=admit_retriever,
        graph_service=GraphExpansionService(
            RuntimeKnowledgeGraph(
                nodes=custom_nodes,
                edges=custom_edges,
                outgoing=custom_out,
                incoming=custom_in,
                evidence_by_id={
                    "ev-seed-flat-1": n_admit_seed,
                    "ev-kg-admit-only": n_admit_kg,
                },
            )
        ),
        grounding_adapter=runner.runtime.grounding_adapter,
    )
    from backend.detection_spec.llm_provider import FakeLLMProvider
    admit_draft = {
        "title": "Opaque Alert PowerShell",
        "detection_objective": "Detects powershell.exe -EncodedCommand via KG expansion.",
        "attack_techniques": [],
        "log_source": {"category": "process_creation", "product": "windows", "source_evidence_ids": ["ev-kg-admit-only"]},
        "required_fields": ["Image", "CommandLine"],
        "selection_conditions": [
            {
                "selection_id": "sel_1",
                "field": "CommandLine",
                "operator": "contains",
                "value": "-EncodedCommand",
                "evidence_ids": ["ev-kg-admit-only"],
            }
        ],
        "filters": [],
        "condition": "sel_1",
        "rationale": "Grounded by 1-hop KG-only evidence.",
        "evidence_ids": ["ev-kg-admit-only"],
        "model_confidence": 0.9,
        "limitations": [],
    }
    admit_runner = AblationRunner(
        session=test_db_session,
        runtime=admit_rt,
        llm_provider=FakeLLMProvider([admit_draft, admit_draft]),
    )
    admit_cmp = admit_runner.run_ablation(kg_only_tk, experiment_id="EXP-R1-02-KG-ADMIT")
    trace_admit = admit_runner.trace_service.build_trace(admit_cmp.kg_run_id)
    assert admit_cmp.evidence_difference["kg_only_fusion_evidence_count"] >= 1
    assert "ev-kg-admit-only" in admit_cmp.evidence_difference["kg_only_evidence_ids"]
    assert trace_admit.evidence_lineage["SERIALIZED"]["verification_status"] == "VERIFIED"
    assert "ev-kg-admit-only" in trace_admit.evidence_lineage["INCLUDED"]["evidence_ids"]
    assert "ev-kg-admit-only" in trace_admit.evidence_lineage["VERIFIED"]["verified_evidence_ids"]
    # 4. Excluded candidates never appear in INCLUDED/SERIALIZED/VERIFIED
    excluded_ids = {
        c.get("evidence_id")
        for c in (trace_kg.evidence_lineage["SELECTED"].get("excluded_candidates") or [])
        if isinstance(c, dict)
    }
    assert excluded_ids.isdisjoint(set(trace_kg.evidence_lineage["INCLUDED"]["evidence_ids"]))
    assert excluded_ids.isdisjoint(set(trace_kg.evidence_lineage["SERIALIZED"]["evidence_ids"]))
    assert excluded_ids.isdisjoint(set(trace_kg.evidence_lineage["VERIFIED"]["verified_evidence_ids"]))

    # 5. Genuine zero-contribution KG_ASSISTED arm when KG yields 0 expansions keeps assigned architecture cleanly
    from backend.application.integration.research_runtime_factory import ResearchRuntimeContainer
    empty_rg = RuntimeKnowledgeGraph(nodes={}, edges={})
    empty_runtime = ResearchRuntimeContainer(
        retriever=runner.runtime.retriever,
        graph_service=GraphExpansionService(empty_rg),
        grounding_adapter=runner.runtime.grounding_adapter,
    )
    zero_runner = AblationRunner(
        session=test_db_session,
        runtime=empty_runtime,
        llm_provider=ControlledTestLLMProvider(model_identifier="controlled-deterministic-v1"),
    )
    zero_cmp = zero_runner.run_ablation(tk, experiment_id="EXP-R1-02-GENUINE-ZERO-KG")
    trace_zero_kg = zero_runner.trace_service.build_trace(zero_cmp.kg_run_id)
    assert trace_zero_kg.generation_architecture == "KG_ASSISTED"
    assert zero_cmp.evidence_difference["kg_only_fusion_evidence_count"] == 0
    assert trace_zero_kg.context.kg_triples_injected_count == 0
    assert trace_zero_kg.graph_triple_lineage["SERIALIZED"]["count"] == 0
