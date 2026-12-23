"""Comprehensive In-Process Router Registration and Direct Endpoint-Handler Test Suite.

Provides in-process endpoint verification for FastAPI routes and response model checks
via direct route-handler dispatch, avoiding Windows sandbox socketpair deadlocks.
"""

import pytest
from backend.api.main import create_app
from backend.persistence.database import get_session
from backend.api.routes.evidence import (
    get_evidence_detail,
    get_run_scoped_evidence,
    get_phase3_scientific_trace,
)
from backend.api.routes.generation import (
    get_generation_run,
    get_research_trace,
)

# Initialize app for route registration inspection
app = create_app()


def test_registered_route_paths():
    """Verify all required API route endpoints are properly registered on domain routers."""
    from backend.api.routes import system_router, evidence_router, generation_router
    system_paths = [r.path for r in system_router.routes]
    evidence_paths = [r.path for r in evidence_router.routes]
    gen_paths = [r.path for r in generation_router.routes]

    # Check for presence of endpoints
    assert "/health" in system_paths
    assert "/capabilities" in system_paths
    assert "/evidence/{evidence_id}" in evidence_paths
    assert "/generation-runs/{run_id}/evidence/{evidence_id}" in evidence_paths
    assert "/generation-runs/{run_id}/phase3-scientific-trace" in evidence_paths
    assert "/generation-runs" in gen_paths
    assert "/generation-runs/{run_id}" in gen_paths
    assert "/generation-runs/{generation_run_id}/research-trace" in gen_paths


def test_evidence_endpoint_direct_dispatch():
    """Verify evidence route handler dispatch and response model serialization."""
    # 1. Global catalog evidence
    eid = "b63d6735-d1f0-55de-b1c5-114b4be46366"
    res = get_evidence_detail(eid)
    assert res.evidence_id == eid
    assert res.attack_technique_id == "T1059.001"
    assert res.resolution_status == "RESOLVED_CATALOG"
    assert res.source_dataset == "mitre_attack"
    
    # 2. Run-scoped evidence for RUN B
    run_id = "5922df6c-0079-4b2c-8ff2-6a50662e67b3"
    with get_session() as db:
        run_res = get_run_scoped_evidence(run_id, eid, db)
        assert run_res.run_id == run_id
        assert run_res.evidence_id == eid
        assert run_res.retrieval_status == "RETRIEVED"
        assert run_res.retrieval_rank == 1
        assert run_res.retrieval_score == 1.0279
        assert run_res.exact_match_boost == 1.0
        assert run_res.rrf_score == 0.027888
        assert run_res.fusion_selection_status == "SUPPORTING"
        assert run_res.included_in_context is True

        # 3. Phase 3 scientific trace export for RUN B
        trace_res = get_phase3_scientific_trace(run_id, db)
        assert trace_res.run_id == run_id
        assert trace_res.llm_draft.get("draft_status") == "SUCCESS"
        assert trace_res.llm_draft.get("provider_class") == "ControlledDemoLLMProvider"
        assert trace_res.llm_draft.get("model_identifier") == "controlled-deterministic-v1"
        assert trace_res.retrieval.retrieved_count >= 1
        assert trace_res.knowledge_graph.kg_execution_status == "SUCCESS"
        assert len(trace_res.knowledge_graph.unselected_candidates) >= 1
        assert "T1059.003" in trace_res.knowledge_graph.unselected_candidates[0].label


def test_generation_run_endpoint_direct_dispatch():
    """Verify generation run handler dispatch and schema response for representative runs."""
    with get_session() as db:
        from backend.persistence.repositories import (
            GenerationRunRepository,
            SecurityTicketRepository,
            SigmaRuleRepository,
        )
        gen_repo = GenerationRunRepository(session=db)
        ticket_repo = SecurityTicketRepository(session=db)
        rule_repo = SigmaRuleRepository(session=db)

        # RUN 2cda: Controlled Live Completed Run
        run_2cda = get_generation_run("2cda433c-d82c-4599-8a86-4f531f021dcd", gen_repo=gen_repo, ticket_repo=ticket_repo, rule_repo=rule_repo)
        assert run_2cda.id == "2cda433c-d82c-4599-8a86-4f531f021dcd"
        assert run_2cda.mode == "LIVE_GENERATION"
        assert run_2cda.status == "COMPLETED"
        assert run_2cda.detection_specification is not None
        assert run_2cda.detection_specification.condition == "sel_image and sel_cmd"
        
        # RUN D5: Taxonomy Rejection
        run_d5 = get_generation_run("ef868095-2b6d-401a-9e7e-9d5714bc1141", gen_repo=gen_repo, ticket_repo=ticket_repo, rule_repo=rule_repo)
        assert run_d5.id == "ef868095-2b6d-401a-9e7e-9d5714bc1141"
        assert run_d5.mode == "LIVE_GENERATION"
        assert run_d5.generation_architecture == "KG_ASSISTED"
        assert run_d5.status == "FAILED"
        assert run_d5.detection_specification is None
        
        # Frozen Demo Case 01
        run_frozen = get_generation_run("929c6443-8db6-5804-89a3-3ca218182632", gen_repo=gen_repo, ticket_repo=ticket_repo, rule_repo=rule_repo)
        assert run_frozen.id == "929c6443-8db6-5804-89a3-3ca218182632"
        assert run_frozen.mode == "FROZEN_DEMO"
        assert run_frozen.status == "COMPLETED"
