"""Controlled ablation experiment comparing FLAT_RETRIEVAL_NO_KG vs KG_ASSISTED on Case 01 (Phase APP-3.6B)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from sqlalchemy.orm import Session

from backend.application.integration import ResearchRuntimeFactory
from backend.application.research_trace import AblationComparison, AblationRunner
from backend.persistence.models import SecurityTicketRecord
from backend.persistence.repositories import SecurityTicketRepository
from scripts.security_event_adapter import SimulatorEvent, adapt_event_to_ticket_request
from tests.integration.conftest import ControlledTestLLMProvider


def test_controlled_ablation_case_01(
    test_db_session: Session,
    controlled_test_llm_provider: ControlledTestLLMProvider,
):
    """Verify controlled ablation across FLAT_RETRIEVAL_NO_KG and KG_ASSISTED on Case 01."""
    repo_root = ResearchRuntimeFactory.resolve_repo_root()
    fixture_path = repo_root / "scripts" / "fixtures" / "security_events" / "case_01_powershell_encoded.json"
    assert fixture_path.exists()

    with open(fixture_path, "r", encoding="utf-8") as f:
        event_dict = json.load(f)

    sim_event = SimulatorEvent.from_dict(event_dict)
    ticket_req = adapt_event_to_ticket_request(
        sim_event, ticket_id="TICKET-ABLATION-PS-001"
    )

    ticket_repo = SecurityTicketRepository(test_db_session)
    content_bytes = ticket_req["raw_content"].encode("utf-8")
    expected_fingerprint = hashlib.sha256(content_bytes).hexdigest()

    ticket_rec = SecurityTicketRecord(
        id="ticket-uuid-ablation-ps-001",
        ticket_id=ticket_req["ticket_id"],
        title=ticket_req["title"],
        severity=ticket_req["severity"],
        status="INGESTED",
        raw_content=ticket_req["raw_content"],
        raw_hash=expected_fingerprint,
        observables=[],
        quality_gate_result={},
    )
    ticket_repo.save(ticket_rec)

    runner = AblationRunner(
        session=test_db_session,
        llm_provider=controlled_test_llm_provider,
    )
    comparison = runner.run_ablation(ticket_rec, experiment_id="EXP-CASE01-ABLATION")

    assert isinstance(comparison, AblationComparison)
    assert comparison.experiment_id == "EXP-CASE01-ABLATION"
    assert comparison.ticket_id == "TICKET-ABLATION-PS-001"
    assert comparison.ticket_fingerprint == expected_fingerprint
    assert comparison.provider_mode == "CONTROLLED_TEST_PROVIDER"

    # Distinct runs generated
    assert comparison.flat_run_id != comparison.kg_run_id

    # Architecture A: Flat Retrieval (No KG)
    flat = comparison.flat_metrics
    assert flat.retrieved_evidence_count > 0
    assert flat.kg_candidate_count == 0
    assert flat.kg_path_count == 0
    assert flat.fusion_supporting_evidence_count > 0
    assert flat.context_evidence_count > 0
    assert flat.spec_verification_status == "VERIFIED"
    assert flat.sigma_conformance_status == "CONFORMANCE_VERIFIED"
    assert flat.generation_completed_status == "COMPLETED"

    # Architecture B: KG Assisted
    kg = comparison.kg_metrics
    assert kg.retrieved_evidence_count > 0
    assert kg.kg_candidate_count > 0
    assert kg.kg_path_count > 0
    assert kg.fusion_supporting_evidence_count > 0
    assert kg.context_evidence_count > 0
    assert kg.spec_verification_status == "VERIFIED"
    assert kg.sigma_conformance_status == "CONFORMANCE_VERIFIED"
    assert kg.generation_completed_status == "COMPLETED"

    # Evidence Difference Assertions
    diff = comparison.evidence_difference
    assert diff["delta_kg_candidates"] > 0
    assert diff["delta_kg_paths"] > 0
    assert diff["shared_fusion_evidence_count"] > 0
    assert diff["upstream_retrieval_identical"] is True
    assert diff["retrieval_count"] == flat.retrieved_evidence_count == kg.retrieved_evidence_count

    # Enforce identical ordered retrieval evidence IDs across Flat and KG
    trace_flat = runner.trace_service.build_trace(comparison.flat_run_id)
    trace_kg = runner.trace_service.build_trace(comparison.kg_run_id)
    flat_retrieval_eids = [item.evidence_id for item in trace_flat.retrieval.evidence_items]
    kg_retrieval_eids = [item.evidence_id for item in trace_kg.retrieval.evidence_items]
    assert len(flat_retrieval_eids) > 0
    assert flat_retrieval_eids == kg_retrieval_eids

    # Scientific Boundaries Check (Rules 24 & 25)
    assert diff["kg_only_fusion_evidence_count"] == 0
    assert (
        "KG expansion added relational candidates, but no KG-only evidence survived final fusion selection."
        in comparison.scientific_claims_supported
    )
    assert (
        "Under controlled same-input execution, KG_ASSISTED introduced additional relational candidates and traversal paths while the upstream flat retrieval result set remained unchanged by experimental design."
        in comparison.scientific_claims_supported
    )
    assert (
        "Prior frozen research finding (Method D): Method D preserved aggregate flat-retrieval quality on the 10-query reference set."
        in comparison.scientific_claims_supported
    )
    assert "Evaluation isolation asserted: 0 EVALUATION_ONLY graph edges traversed." in comparison.scientific_claims_supported

    # Ensure accuracy/precision/recall/F1 claims are strictly rejected
    assert (
        "No retrieval-quality or detection-accuracy improvement is inferred from APP-3.6B because the synthetic live inputs do not provide independent relevance/holdout labels."
        in comparison.scientific_claims_rejected
    )
    for claim in comparison.scientific_claims_supported:
        assert "precision" not in claim.lower()
        assert "recall" not in claim.lower()
        assert "f1" not in claim.lower()
        assert "accuracy" not in claim.lower()
        assert "kg improved final evidence" not in claim.lower()

