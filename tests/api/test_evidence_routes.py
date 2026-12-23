"""Direct execution and schema validation tests for Evidence Resolution and Phase 3 Scientific Trace."""

import pytest
from backend.api.routes.evidence import (
    get_evidence_detail,
    get_run_scoped_evidence,
    get_phase3_scientific_trace,
)
from backend.persistence.database import get_session
from backend.api.errors import NotFoundException


def test_global_evidence_resolution_b63d6735():
    """Verify global resolution for authentic MITRE ATT&CK evidence b63d6735."""
    eid = "b63d6735-d1f0-55de-b1c5-114b4be46366"
    res = get_evidence_detail(eid)
    assert res.evidence_id == eid
    assert res.source_dataset == "mitre_attack"
    assert res.attack_technique_id == "T1059.001"
    assert res.title == "PowerShell"
    assert "PowerShell" in (res.bounded_text_excerpt or "")
    assert res.resolution_status == "RESOLVED_CATALOG"
    assert res.source_revision == "6cda5ad8462c79e14fbb872f4e09059b18e0cfc4"
    assert res.source_url == "https://attack.mitre.org/techniques/T1059/001"


def test_global_evidence_resolution_frozen_ev_ps_001():
    """Verify global resolution for frozen fixture ev_ps_001."""
    eid = "ev_ps_001"
    res = get_evidence_detail(eid)
    assert res.evidence_id == eid
    assert res.resolution_status == "FROZEN_FIXTURE_REFERENCE"
    assert res.attack_technique_id == "T1059.001"
    assert "PowerShell" in (res.bounded_text_excerpt or "")


def test_global_evidence_resolution_unresolved():
    """Verify unknown ID returns honest REFERENCE_UNRESOLVED status."""
    eid = "non-existent-uuid-9999"
    res = get_evidence_detail(eid)
    assert res.evidence_id == eid
    assert res.resolution_status == "REFERENCE_UNRESOLVED"
    assert res.source_dataset == "UNKNOWN"


def test_run_scoped_evidence_resolution_run_b():
    """Verify run-scoped resolution in RUN B (5922df6c)."""
    run_id = "5922df6c-0079-4b2c-8ff2-6a50662e67b3"
    eid = "b63d6735-d1f0-55de-b1c5-114b4be46366"
    with get_session() as db:
        res = get_run_scoped_evidence(run_id, eid, db)
        assert res.run_id == run_id
        assert res.evidence_id == eid
        assert res.retrieval_status == "RETRIEVED"
        assert res.retrieval_rank == 1
        assert res.retrieval_score == 1.0279
        assert res.exact_match_boost == 1.0
        assert res.rrf_score == 0.027888
        assert res.fusion_selection_status == "SUPPORTING"
        assert res.included_in_context is True
        assert res.prompt_injected is True
        assert res.cited_in_spec is True
        assert res.claim_support_status == "CLAIM_SUPPORTED"
        assert res.resolution_status == "RESOLVED_REVISION_MATCH"


def test_phase3_scientific_trace_run_b():
    """Verify full Phase 3 scientific trace generation for RUN B."""
    run_id = "5922df6c-0079-4b2c-8ff2-6a50662e67b3"
    with get_session() as db:
        trace = get_phase3_scientific_trace(run_id, db)
        assert trace.run_id == run_id
        assert trace.ticket_business_id == "TICKET-DEMO-LIVE-PWSH-001"
        assert trace.run_status == "COMPLETED"

        # Check retrieval section
        assert trace.retrieval.retrieval_status == "SUCCESS"
        assert trace.retrieval.retrieved_count == 50
        assert len(trace.retrieval.items) > 0
        top = trace.retrieval.items[0]
        assert top.evidence_id == "b63d6735-d1f0-55de-b1c5-114b4be46366"
        assert top.retrieval_score == 1.0279
        assert top.exact_match is True

        # Check Knowledge Graph section
        assert trace.knowledge_graph.kg_execution_status == "SUCCESS"
        assert trace.knowledge_graph.traversal_executed is True
        assert len(trace.knowledge_graph.unselected_candidates) > 0
        assert any("01ad9c42" in c.node_id for c in trace.knowledge_graph.unselected_candidates)

        # Check LLM Draft section
        assert trace.llm_draft["provider_class"] == "ControlledDemoLLMProvider"
        assert trace.llm_draft["execution_time_ms"] == 8

        # Check Component attributions
        assert len(trace.component_attributions) == 4
        assert trace.evidence_coverage_summary.eligible_components_count == 4
        assert trace.evidence_coverage_summary.coverage_percentage == 50.0

        # Check Verification handoff
        assert trace.verification_handoff["stage9_status"] == "SUCCESS"
        assert trace.verification_handoff["rule_compiled"] is True


def test_phase3_scientific_trace_historical_failed_d5():
    """Verify Phase 3 trace for RUN D5 preserves honest unpersisted draft notice."""
    run_id = "ef868095-2b6d-401a-9e7e-9d5714bc1141"
    with get_session() as db:
        trace = get_phase3_scientific_trace(run_id, db)
        assert trace.run_id == run_id
        assert trace.run_status == "FAILED"
        assert trace.llm_draft["draft_availability_status"] == "HISTORICAL_UNPERSISTED_REJECTED_DRAFT"
        assert "Historical Run Unpersisted Draft" in trace.llm_draft["honest_non_persistence_notice"]
        assert trace.verification_handoff["stage9_status"] == "FAILED"
        assert len(trace.verification_handoff["validation_reasons"]) > 0


def test_phase3_scientific_trace_historical_failed_d4():
    """Verify Phase 3 trace for RUN D4 preserves honest unpersisted draft notice and rejection diagnostics."""
    run_id = "e68641cb-f540-406e-b1ee-4acb631b3754"
    with get_session() as db:
        trace = get_phase3_scientific_trace(run_id, db)
        assert trace.run_id == run_id
        assert trace.run_status == "FAILED"
        assert trace.llm_draft["draft_availability_status"] == "HISTORICAL_UNPERSISTED_REJECTED_DRAFT"
        assert trace.verification_handoff["stage9_status"] == "FAILED"
        assert any("sel_image" in r for r in trace.verification_handoff["validation_reasons"])


def test_phase3_scientific_trace_unknown_run():
    """Verify 404/NotFoundException on non-existent run ID."""
    with get_session() as db:
        with pytest.raises(NotFoundException):
            get_phase3_scientific_trace("00000000-0000-0000-0000-000000000000", db)
