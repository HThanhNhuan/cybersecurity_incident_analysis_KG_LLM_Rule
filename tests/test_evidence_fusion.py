"""Unit and Integration Tests for Phase EF-1: Evidence Fusion & Bundle Specification.

Validates:
1. Strict Deduplication by evidence_id (single item, DUAL candidate_origin).
2. Provenance and Dual-Origin Preservation (flat rank + graph path).
3. Score Normalization & Explainability (bounded [0.0, 1.0], ScoreTrace explainable).
4. Weight Constraint Invariants (weights sum to 1.0, validation on error).
5. Anti-Leakage & Physical Isolation Fail-Closed Barriers:
   - Rejection of EvaluationLabelStore.
   - Fail-closed on GraphScope.EVALUATION_ONLY edges.
   - Invariance to target_evidence_ids injection.
6. Grounded Detection Context:
   - Techniques, tactics, analytics grounded in graph/reference knowledge only.
   - Zero hallucination for missing log sources.
7. Reproducibility & Canonical Serialization:
   - Deterministic UUIDv5 bundle_id.
   - Deterministic sorting and byte-level hash stability.
   - Budget enforcement (max_supporting_evidence).
   - Non-mutation of input candidate lists.
8. Synthetic Fixture Cases A, B, C, D, E.

Design Reference: docs/THESIS_IMPLEMENTATION_LOG.md (Phase EF-1)
"""

import copy
import inspect
import json
import pytest
from typing import Any, Dict, List

from backend.fusion.bundle_serializer import BundleSerializer
from backend.fusion.evidence_fusion_service import EvidenceFusionService
from backend.fusion.fusion_config import EvidenceFusionConfig
from backend.fusion.fusion_models import (
    CandidateOrigin,
    DetectionContext,
    EvidenceBundle,
    FusedEvidenceItem,
    GraphContextItem,
    GraphContextOrigin,
)
from backend.fusion.score_normalizer import ScoreNormalizer
from backend.graph.graph_schema import (
    EdgeConfidenceTier,
    EdgeProvenance,
    EvidenceNode,
    GraphScope,
    KGEdge,
    NodeType,
    RelationType,
)
from backend.graph.knowledge_graph_builder import (
    EvaluationLabelStore,
    RuntimeKnowledgeGraph,
)
from backend.models.retrieval_result import RetrievalResult
from backend.models.security_ticket import (
    BrowserTelemetry,
    IOCItem,
    IOCType,
    MITREMapping,
    SecurityTicket,
    TicketSeverity,
)


# =====================================================================
# FIXTURES & HELPERS
# =====================================================================

def make_test_provenance(collection: str = "mitre_stix", file_name: str = "enterprise-attack.json") -> EdgeProvenance:
    """Create valid runtime EdgeProvenance object for tests."""
    return EdgeProvenance(
        source_file=file_name,
        source_path=f"data/{file_name}",
        source_collection=collection,
        loader_module="test_loader",
    )


@pytest.fixture
def default_config() -> EvidenceFusionConfig:
    return EvidenceFusionConfig()


@pytest.fixture
def fusion_service(default_config: EvidenceFusionConfig) -> EvidenceFusionService:
    return EvidenceFusionService(config=default_config)


@pytest.fixture
def sample_ticket() -> SecurityTicket:
    return SecurityTicket(
        ticket_id="TICKET-2026-TEST-001",
        ingestion_source="browser_extension",
        telemetry=BrowserTelemetry(
            page_title="Suspicious Privilege Escalation Alert",
            page_context="Host alert involving sudo and setuid bypass execution",
        ),
        iocs=[
            IOCItem(
                type=IOCType.IPV4,
                value="198.51.100.45",
                extraction_source="network_connection",
                confidence=0.95,
                tags=["c2", "drop_site"],
            ),
            IOCItem(
                type=IOCType.DOMAIN,
                value="malicious-staging.xyz",
                extraction_source="dns_query",
                confidence=0.90,
                tags=["staging"],
            ),
        ],
        severity=TicketSeverity.HIGH,
    )


# =====================================================================
# 1. DEDUPLICATION & DUAL ATTRIBUTION TESTS
# =====================================================================

def test_fusion_deduplicates_same_evidence_id(fusion_service: EvidenceFusionService):
    """Verify that multiple occurrences of the same evidence_id produce exactly one FusedEvidenceItem."""
    ticket = {"ticket_id": "T-DEDUP-01", "query_text": "T1548 privilege escalation sudo"}
    flat_results = [
        RetrievalResult(
            evidence_id="ev_duplicate_1",
            source="cti_realm",
            evidence_type="source_context",
            raw_value="Execution of sudo with setuid privileges",
            normalized_value="sudo execution",
            retrieval_method="hybrid_rrf",
            raw_score=0.95,
            rank=1,
            fused_score=0.95,
        ),
        RetrievalResult(
            evidence_id="ev_duplicate_1",  # Same evidence repeated
            source="cti_realm",
            evidence_type="source_context",
            raw_value="Execution of sudo with setuid privileges",
            normalized_value="sudo execution",
            retrieval_method="bm25",
            raw_score=0.80,
            rank=3,
        ),
    ]

    bundle = fusion_service.fuse(
        ticket=ticket,
        flat_results=flat_results,
    )

    ev_ids = [it.evidence_id for it in bundle.supporting_evidence]
    assert ev_ids == ["ev_duplicate_1"]
    assert len(bundle.supporting_evidence) == 1


def test_dual_origin_preserves_flat_and_graph_provenance(fusion_service: EvidenceFusionService):
    """When an evidence item appears through flat retrieval and graph expansion, candidate_origin is DUAL."""
    ticket = {"ticket_id": "T-DUAL-01", "query_text": "T1059 Command and Scripting Interpreter"}
    flat_results = [
        RetrievalResult(
            evidence_id="ev_dual_100",
            source="mitre_attack",
            evidence_type="attack_mapping",
            raw_value="T1059.001 PowerShell execution",
            normalized_value="T1059.001",
            retrieval_method="hybrid_rrf",
            raw_score=0.90,
            rank=1,
            fused_score=0.90,
            provenance={"source_revision": "attack-v14.1"},
        )
    ]
    discovered_ids = ["ev_dual_100"]
    path_explanations = [
        "seed:ev_dual_100 -> EVIDENCE_REFERS_TO -> attack_technique:T1059 -> SUBTECHNIQUE_OF -> ev_dual_100"
    ]

    bundle = fusion_service.fuse(
        ticket=ticket,
        flat_results=flat_results,
        discovered_evidence_ids=discovered_ids,
        path_explanations=path_explanations,
    )

    assert len(bundle.supporting_evidence) == 1
    item = bundle.supporting_evidence[0]
    assert item.evidence_id == "ev_dual_100"
    assert item.candidate_origin == CandidateOrigin.DUAL
    assert item.retrieval_rank == 1
    assert item.retrieval_score == 0.90
    assert len(item.graph_path) >= 1
    assert item.provenance.get("source_revision") == "attack-v14.1"


# =====================================================================
# 2. SCORE NORMALIZATION & EXPLAINABILITY TESTS
# =====================================================================

def test_final_score_is_bounded_0_1(fusion_service: EvidenceFusionService):
    """Verify that final_fusion_score is strictly clamped within [0.0, 1.0]."""
    normalizer = fusion_service.normalizer

    for raw_r in [-1.0, 0.0, 0.5, 1.0, 50.0]:
        for raw_g in [-1.0, 0.0, 0.5, 1.0, 20.0]:
            for rank in [None, 1, 5, 20]:
                score, trace = normalizer.compute_fusion_score(
                    raw_retrieval_score=raw_r,
                    retrieval_rank=rank,
                    retrieval_method="hybrid_rrf",
                    raw_graph_score=raw_g,
                    graph_hops=1,
                    source="mitre_attack",
                    evidence_role="reference_knowledge",
                    ticket_text="Test prompt",
                    observables=[],
                    evidence_text="Test evidence",
                )
                assert 0.0 <= score <= 1.0
                assert 0.0 <= trace["final_fusion_score"] <= 1.0
                assert 0.0 <= trace["norm_retrieval_score"] <= 1.0
                assert 0.0 <= trace["norm_graph_score"] <= 1.0
                assert 0.0 <= trace["source_reliability_score"] <= 1.0
                assert 0.0 <= trace["ticket_match_score"] <= 1.0


def test_final_score_components_are_explainable(fusion_service: EvidenceFusionService):
    """Verify that score_trace records all weights, normalized values, and weighted components."""
    ticket = {"ticket_id": "T-TRACE-01", "query_text": "Privilege escalation sudo"}
    flat_results = [
        RetrievalResult(
            evidence_id="ev_trace_1",
            source="cti_realm",
            evidence_type="source_context",
            raw_value="sudo setuid execution",
            normalized_value="sudo execution",
            retrieval_method="hybrid_rrf",
            raw_score=0.85,
            rank=1,
            fused_score=0.85,
        )
    ]

    bundle = fusion_service.fuse(
        ticket=ticket,
        flat_results=flat_results,
    )

    item = bundle.supporting_evidence[0]
    trace = item.score_trace
    assert "w_retrieval" in trace
    assert "w_graph" in trace
    assert "w_source" in trace
    assert "w_ticket" in trace
    assert "component_retrieval" in trace
    assert "component_graph" in trace
    assert "component_source" in trace
    assert "component_ticket" in trace
    assert "final_fusion_score" in trace

    recomputed = (
        trace["component_retrieval"]
        + trace["component_graph"]
        + trace["component_source"]
        + trace["component_ticket"]
    )
    assert abs(recomputed - trace["final_fusion_score"]) < 1e-3


def test_weights_sum_to_one():
    """Verify that EvidenceFusionConfig enforces weight sum == 1.0 and raises ValueError on invalid weights."""
    valid_cfg = EvidenceFusionConfig(w_retrieval=0.40, w_graph=0.25, w_source=0.20, w_ticket=0.15)
    assert abs(valid_cfg.w_retrieval + valid_cfg.w_graph + valid_cfg.w_source + valid_cfg.w_ticket - 1.0) < 1e-6

    with pytest.raises(ValueError, match="Fusion weights must sum to 1.0"):
        EvidenceFusionConfig(w_retrieval=0.50, w_graph=0.50, w_source=0.20, w_ticket=0.10)


def test_missing_graph_score_defaults_to_zero(fusion_service: EvidenceFusionService):
    """If an evidence item has no graph discovery path, S_graph is exactly 0.0."""
    ticket = {"ticket_id": "T-NOGRAPH-01", "query_text": "Plain text query"}
    flat_results = [
        RetrievalResult(
            evidence_id="ev_flat_only",
            source="digitalside",
            evidence_type="indicator",
            raw_value="10.0.0.1",
            normalized_value="10.0.0.1",
            retrieval_method="hybrid_rrf",
            raw_score=0.8,
            rank=2,
        )
    ]

    bundle = fusion_service.fuse(ticket=ticket, flat_results=flat_results)
    item = bundle.supporting_evidence[0]
    assert item.graph_relevance_score == 0.0
    assert item.score_trace["norm_graph_score"] == 0.0
    assert item.score_trace["component_graph"] == 0.0


def test_ticket_exact_observable_match_increases_ticket_score(fusion_service: EvidenceFusionService):
    """An exact IoC match between ticket and evidence significantly boosts ticket_match_score."""
    normalizer = fusion_service.normalizer

    # Without observable match
    score_no_match = normalizer.ticket_match_score(
        ticket_text="Generic security alert",
        observables=[{"type": "ipv4", "value": "198.51.100.22"}],
        evidence_text="Different host traffic to 10.0.0.1 without any relevant IP",
    )

    # With exact observable match
    score_with_match = normalizer.ticket_match_score(
        ticket_text="Generic security alert",
        observables=[{"type": "ipv4", "value": "198.51.100.22"}],
        evidence_text="Traffic observed outbound to C2 host 198.51.100.22 on port 443",
    )

    assert score_with_match >= 0.90
    assert score_with_match > score_no_match


# =====================================================================
# 3. ANTI-LEAKAGE & RUNTIME ISOLATION TESTS
# =====================================================================

def test_no_evaluation_scope_graph_edges_in_bundle(fusion_service: EvidenceFusionService):
    """Verify that an injected GraphScope.EVALUATION_ONLY edge causes fail-closed rejection."""
    prov = make_test_provenance(collection="test", file_name="eval_test.json")
    eval_edge = KGEdge(
        edge_id="eval_leak_edge_001",
        source_id="benchmark_scenario:SCN-01",
        target_id="evidence:ev_01",
        relation_type=RelationType.RELATED_TO_SCENARIO,
        confidence_tier=EdgeConfidenceTier.DETERMINISTIC,
        confidence=1.0,
        graph_scope=GraphScope.EVALUATION_ONLY,  # FORBIDDEN SCOPE
        provenance=prov,
    )

    ticket = {"ticket_id": "T-LEAK-01", "query_text": "Leak test"}
    with pytest.raises(ValueError, match="GraphScope.EVALUATION_ONLY"):
        fusion_service.fuse(
            ticket=ticket,
            traversed_edges=[eval_edge],
        )


def test_evaluation_label_store_not_accepted(fusion_service: EvidenceFusionService):
    """Passing an EvaluationLabelStore instance to fuse() raises TypeError immediately."""
    eval_store = EvaluationLabelStore()
    ticket = {"ticket_id": "T-STORE-01", "query_text": "Reject store"}

    with pytest.raises(TypeError, match="EvaluationLabelStore is strictly forbidden"):
        fusion_service.fuse(
            ticket=ticket,
            runtime_graph=eval_store,  # Type violation
        )


def test_target_labels_do_not_affect_bundle_generation(fusion_service: EvidenceFusionService):
    """Injecting forbidden evaluation keys (target_evidence_ids) raises ValueError fail-closed."""
    ticket = {"ticket_id": "T-LABELS-01", "query_text": "Privilege escalation"}

    with pytest.raises(ValueError, match="Evaluation ground-truth parameter"):
        fusion_service.fuse(
            ticket=ticket,
            target_evidence_ids=["ev_gt_01", "ev_gt_02"],  # FORBIDDEN EVALUATION PARAMETER
        )


# =====================================================================
# 4. GROUNDED GRAPH & DETECTION CONTEXT TESTS
# =====================================================================

def test_graph_context_preserves_relation_and_provenance(fusion_service: EvidenceFusionService):
    """Verify GraphContextItem preserves relational predicate, tiers, and provenance."""
    prov = make_test_provenance(collection="mitre_stix", file_name="enterprise-attack.json")
    edge = KGEdge(
        edge_id="edge_safe_01",
        source_id="canonical_entity:attack_technique:T1548",
        target_id="canonical_entity:attack_tactic:TA0004",
        relation_type=RelationType.BELONGS_TO,
        confidence_tier=EdgeConfidenceTier.DETERMINISTIC,
        confidence=1.0,
        graph_scope=GraphScope.REFERENCE,
        provenance=prov,
    )

    ticket = {"ticket_id": "T-GRAPH-01", "query_text": "T1548 tactic check"}
    bundle = fusion_service.fuse(
        ticket=ticket,
        traversed_edges=[edge],
    )

    assert len(bundle.graph_context) == 1
    g_item = bundle.graph_context[0]
    assert g_item.source_node_id == "canonical_entity:attack_technique:T1548"
    assert g_item.relation_type == "BELONGS_TO"
    assert g_item.graph_scope == "REFERENCE"
    assert g_item.confidence_tier == "DETERMINISTIC"
    assert g_item.provenance.get("source_collection") == "mitre_stix"


def test_detection_context_uses_grounded_attack_techniques_only(fusion_service: EvidenceFusionService):
    """ATT&CK techniques in DetectionContext must come strictly from grounded evidence/graph entities."""
    ticket = {"ticket_id": "T-TECH-01", "query_text": "Investigate alert with technique T1548.001"}
    flat_results = [
        RetrievalResult(
            evidence_id="ev_tech_01",
            source="mitre_attack",
            evidence_type="attack_mapping",
            raw_value="T1548.001 Setuid and Setgid execution",
            normalized_value="T1548.001",
            retrieval_method="exact_match",
            raw_score=1.0,
            rank=1,
        )
    ]

    bundle = fusion_service.fuse(ticket=ticket, flat_results=flat_results)
    assert "T1548.001" in bundle.detection_context.attack_techniques
    assert "T1548.001" in bundle.attack_techniques


def test_unknown_log_sources_are_not_hallucinated(fusion_service: EvidenceFusionService):
    """When runtime telemetry grounding is missing, required_log_sources must remain strictly empty."""
    ticket = {"ticket_id": "T-NOLOG-01", "query_text": "Kubernetes cluster security event"}
    flat_results = [
        RetrievalResult(
            evidence_id="ev_k8s_01",
            source="cti_realm",
            evidence_type="source_context",
            raw_value="Kubernetes API server anonymous authorization attempt",
            normalized_value="k8s api auth",
            retrieval_method="hybrid_rrf",
            raw_score=0.88,
            rank=1,
        )
    ]

    bundle = fusion_service.fuse(ticket=ticket, flat_results=flat_results)
    # CTI-REALM benchmark telemetry is isolated in EvaluationLabelStore, so runtime bundle has []
    assert bundle.detection_context.required_log_sources == []
    assert bundle.detection_context.required_fields == []


# =====================================================================
# 5. REPRODUCIBILITY & CANONICAL SERIALIZATION TESTS
# =====================================================================

def test_bundle_order_is_deterministic(fusion_service: EvidenceFusionService):
    """Evidence candidates must be ordered deterministically by final_score DESC, rank ASC, ID ASC."""
    ticket = {"ticket_id": "T-ORDER-01", "query_text": "Order check"}
    flat_results = [
        RetrievalResult(
            evidence_id="ev_b",
            source="mitre_attack",
            evidence_type="attack_mapping",
            raw_value="Technique B",
            normalized_value="B",
            retrieval_method="hybrid_rrf",
            raw_score=0.70,
            rank=2,
        ),
        RetrievalResult(
            evidence_id="ev_a",
            source="mitre_attack",
            evidence_type="attack_mapping",
            raw_value="Technique A",
            normalized_value="A",
            retrieval_method="hybrid_rrf",
            raw_score=0.90,
            rank=1,
        ),
    ]

    bundle = fusion_service.fuse(ticket=ticket, flat_results=flat_results)
    eids = [it.evidence_id for it in bundle.supporting_evidence]
    assert eids == ["ev_a", "ev_b"]


def test_bundle_id_is_deterministic(fusion_service: EvidenceFusionService):
    """Identical ticket and evidence produces the exact same deterministic UUIDv5 bundle_id."""
    ticket = {"ticket_id": "T-UUID-01", "query_text": "UUID determinism test"}
    flat_results = [
        RetrievalResult(
            evidence_id="ev_id_1",
            source="mitre_attack",
            evidence_type="attack_mapping",
            raw_value="Technique 1",
            normalized_value="T1",
            retrieval_method="hybrid_rrf",
            raw_score=0.85,
            rank=1,
        )
    ]

    bundle_1 = fusion_service.fuse(ticket=ticket, flat_results=flat_results)
    bundle_2 = fusion_service.fuse(ticket=ticket, flat_results=flat_results)
    assert bundle_1.bundle_id == bundle_2.bundle_id


def test_bundle_serialization_is_byte_reproducible(fusion_service: EvidenceFusionService):
    """Canonical JSON serialization produces identical SHA-256 hash across executions."""
    ticket = {"ticket_id": "T-REPRO-01", "query_text": "Byte reproducibility test"}
    flat_results = [
        RetrievalResult(
            evidence_id="ev_repro_1",
            source="mitre_attack",
            evidence_type="attack_mapping",
            raw_value="Reproducible evidence statement",
            normalized_value="Statement",
            retrieval_method="hybrid_rrf",
            raw_score=0.88,
            rank=1,
        )
    ]

    bundle_1 = fusion_service.fuse(ticket=ticket, flat_results=flat_results)
    bundle_2 = fusion_service.fuse(ticket=ticket, flat_results=flat_results)

    hash_1 = BundleSerializer.compute_canonical_bundle_hash(bundle_1)
    hash_2 = BundleSerializer.compute_canonical_bundle_hash(bundle_2)
    assert hash_1 == hash_2
    assert len(hash_1) == 64


def test_supporting_evidence_budget_enforced():
    """EvidenceBundle supporting_evidence length is strictly capped to max_supporting_evidence."""
    config = EvidenceFusionConfig(max_supporting_evidence=3)
    service = EvidenceFusionService(config=config)

    ticket = {"ticket_id": "T-BUDGET-01", "query_text": "Budget test"}
    flat_results = [
        RetrievalResult(
            evidence_id=f"ev_budget_{i}",
            source="mitre_attack",
            evidence_type="attack_mapping",
            raw_value=f"Evidence {i}",
            normalized_value=f"E{i}",
            retrieval_method="hybrid_rrf",
            raw_score=1.0 / (1.0 + i),
            rank=i,
        )
        for i in range(1, 10)
    ]

    bundle = service.fuse(ticket=ticket, flat_results=flat_results)
    assert len(bundle.supporting_evidence) == 3
    assert len(bundle.detection_context.supporting_evidence_ids) == 3


def test_method_d_candidate_order_not_mutated(fusion_service: EvidenceFusionService):
    """The input method_d_candidates list must not be mutated in-place by the fusion service."""
    ticket = {"ticket_id": "T-NOMUT-01", "query_text": "Non mutation test"}
    original_cands = [
        {"evidence_id": "ev_3", "source": "cti_realm", "flat_score": 0.5, "original_flat_rank": 3},
        {"evidence_id": "ev_1", "source": "cti_realm", "flat_score": 0.9, "original_flat_rank": 1},
        {"evidence_id": "ev_2", "source": "cti_realm", "flat_score": 0.7, "original_flat_rank": 2},
    ]
    snapshot = copy.deepcopy(original_cands)

    bundle = fusion_service.fuse(ticket=ticket, method_d_candidates=original_cands)
    assert original_cands == snapshot


# =====================================================================
# 6. SYNTHETIC TEST FIXTURE CASES (A, B, C, D, E)
# =====================================================================

def test_synthetic_case_a_exact_ioc_ticket(fusion_service: EvidenceFusionService):
    """Case A: Exact IoC ticket.
    - Flat evidence strong, no graph.
    - Expected: High retrieval & ticket score, graph score = 0.
    """
    ticket = {
        "ticket_id": "CASE-A-IOC",
        "title": "Cobalt Strike C2 Alert",
        "description": "Network beacon observed to malicious C2 198.51.100.77",
        "observables": [{"type": "ipv4", "value": "198.51.100.77"}],
    }
    flat_results = [
        RetrievalResult(
            evidence_id="ev_ioc_match",
            source="digitalside",
            evidence_type="indicator",
            raw_value="198.51.100.77",
            normalized_value="198.51.100.77",
            retrieval_method="exact_match",
            raw_score=1.0,
            rank=1,
            context="Confirmed Cobalt Strike IP 198.51.100.77 observed in active malware campaign",
        )
    ]

    bundle = fusion_service.fuse(ticket=ticket, flat_results=flat_results)
    assert len(bundle.supporting_evidence) == 1
    item = bundle.supporting_evidence[0]
    assert item.candidate_origin == CandidateOrigin.FLAT
    assert item.graph_relevance_score == 0.0
    assert item.ticket_match_score >= 0.90
    assert item.source_reliability_score == 0.70  # DigitalSide reliability
    assert item.score_trace["norm_graph_score"] == 0.0
    assert item.final_fusion_score > 0.65


def test_synthetic_case_b_behavioral_attack_ticket(fusion_service: EvidenceFusionService):
    """Case B: Behavioral ATT&CK ticket.
    - Retrieval evidence with graph-linked technique + analytic.
    - Expected: Graph context preserved, techniques grounded.
    """
    ticket = {
        "ticket_id": "CASE-B-ATTACK",
        "title": "Credential Dumping via LSASS",
        "description": "Adversary accessed lsass.exe process memory via MiniDumpWriteDump T1003.001",
    }
    flat_results = [
        RetrievalResult(
            evidence_id="ev_lsass_dump",
            source="mitre_attack",
            evidence_type="attack_mapping",
            raw_value="T1003.001 OS Credential Dumping: LSASS Memory",
            normalized_value="T1003.001",
            retrieval_method="hybrid_rrf",
            raw_score=0.92,
            rank=1,
        )
    ]
    prov = make_test_provenance(collection="mitre_stix", file_name="enterprise-attack.json")
    graph_edges = [
        KGEdge(
            edge_id="edge_lsass_sub",
            source_id="canonical_entity:attack_technique:T1003.001",
            target_id="canonical_entity:attack_technique:T1003",
            relation_type=RelationType.SUBTECHNIQUE_OF,
            confidence_tier=EdgeConfidenceTier.DETERMINISTIC,
            confidence=1.0,
            graph_scope=GraphScope.REFERENCE,
            provenance=prov,
        )
    ]

    bundle = fusion_service.fuse(
        ticket=ticket,
        flat_results=flat_results,
        traversed_edges=graph_edges,
    )

    assert "T1003.001" in bundle.detection_context.attack_techniques
    assert len(bundle.graph_context) == 1
    assert bundle.graph_context[0].relation_type == "SUBTECHNIQUE_OF"


def test_synthetic_case_c_dual_origin_deduplication(fusion_service: EvidenceFusionService):
    """Case C: Same evidence discovered via flat and graph.
    - Expected: Exactly one FusedEvidenceItem with CandidateOrigin.DUAL.
    """
    ticket = {"ticket_id": "CASE-C-DUAL", "query_text": "T1548 Privilege Escalation sudo"}
    flat_results = [
        RetrievalResult(
            evidence_id="ev_shared_target",
            source="cti_realm",
            evidence_type="source_context",
            raw_value="Sudoers file modification allows NOPASSWD execution",
            normalized_value="sudoers modification",
            retrieval_method="hybrid_rrf",
            raw_score=0.85,
            rank=2,
            fused_score=0.85,
        )
    ]
    discovered_ids = ["ev_shared_target"]
    paths = ["seed_01 -> MAPS_TO_TECHNIQUE -> T1548 -> EVIDENCE_REFERS_TO -> ev_shared_target"]

    bundle = fusion_service.fuse(
        ticket=ticket,
        flat_results=flat_results,
        discovered_evidence_ids=discovered_ids,
        path_explanations=paths,
    )

    assert len(bundle.supporting_evidence) == 1
    item = bundle.supporting_evidence[0]
    assert item.evidence_id == "ev_shared_target"
    assert item.candidate_origin == CandidateOrigin.DUAL
    assert item.retrieval_rank == 2
    assert len(item.graph_path) == 1


def test_synthetic_case_d_evaluation_only_edge_fails_closed(fusion_service: EvidenceFusionService):
    """Case D: Evaluation-only edge injected into traversed edges.
    - Expected: Bundle generation fails closed with ValueError.
    """
    ticket = {"ticket_id": "CASE-D-LEAK", "query_text": "Audit leakage"}
    prov = make_test_provenance(collection="cti_realm_benchmark", file_name="benchmark.json")
    poison_edge = KGEdge(
        edge_id="poison_benchmark_edge",
        source_id="benchmark_scenario:SCN-Q05",
        target_id="evidence:ev_eval_target",
        relation_type=RelationType.REQUIRES_TELEMETRY_EVIDENCE,
        confidence_tier=EdgeConfidenceTier.DETERMINISTIC,
        confidence=1.0,
        graph_scope=GraphScope.EVALUATION_ONLY,  # FORBIDDEN SCOPE
        provenance=prov,
    )

    with pytest.raises(ValueError, match="GraphScope.EVALUATION_ONLY"):
        fusion_service.fuse(
            ticket=ticket,
            traversed_edges=[poison_edge],
        )


def test_synthetic_case_e_missing_telemetry_grounding(fusion_service: EvidenceFusionService):
    """Case E: Missing runtime telemetry grounding.
    - Expected: required_log_sources = [], no speculative hallucination.
    """
    ticket = {
        "ticket_id": "CASE-E-NOTELEMETRY",
        "title": "Cloud API Key Leak",
        "description": "AWS access key exposed in public GitHub repository",
    }
    flat_results = [
        RetrievalResult(
            evidence_id="ev_key_leak",
            source="cti_realm",
            evidence_type="source_context",
            raw_value="Exposed AKIAIOSFODNN7EXAMPLE credentials",
            normalized_value="AWS credential leak",
            retrieval_method="hybrid_rrf",
            raw_score=0.80,
            rank=1,
        )
    ]

    bundle = fusion_service.fuse(ticket=ticket, flat_results=flat_results)
    assert bundle.detection_context.required_log_sources == []
    assert bundle.detection_context.required_fields == []
    assert bundle.provenance_summary.benchmark_ground_truth_present is False


# =====================================================================
# PHASE EF-1.1: INTEGRITY & GROUNDING PATCH TESTS
# =====================================================================

def test_detection_context_excludes_facts_from_discarded_candidates():
    """EF-1.1 Synthetic Invariant Test:
    - max_supporting_evidence = 1
    - Candidate A ranked first, supports T1548
    - Candidate B ranked second, supports T1059
    - Expected:
      supporting_evidence contains A only
      DetectionContext contains T1548 only
      T1059 MUST NOT appear in DetectionContext or top attack_techniques
    """
    config = EvidenceFusionConfig(max_supporting_evidence=1)
    service = EvidenceFusionService(config=config)

    ticket = {
        "ticket_id": "TICKET-DISCARD-TEST",
        "title": "Privilege escalation and execution alert",
        "description": "General system alert",
    }
    flat_results = [
        RetrievalResult(
            evidence_id="ev_cand_A",
            source="mitre_attack",
            evidence_type="reference_knowledge",
            raw_value="Technique: T1548 Abuse Elevation Control Mechanism",
            normalized_value="T1548",
            retrieval_method="hybrid_rrf",
            raw_score=0.99,
            rank=1,
        ),
        RetrievalResult(
            evidence_id="ev_cand_B",
            source="mitre_attack",
            evidence_type="reference_knowledge",
            raw_value="Technique: T1059 Command and Scripting Interpreter",
            normalized_value="T1059",
            retrieval_method="hybrid_rrf",
            raw_score=0.40,
            rank=2,
        ),
    ]

    bundle = service.fuse(ticket=ticket, flat_results=flat_results)

    # 1. Budget enforcement
    assert len(bundle.supporting_evidence) == 1
    assert bundle.supporting_evidence[0].evidence_id == "ev_cand_A"

    # 2. Fact provenance: T1548 present, T1059 strictly excluded
    assert "T1548" in bundle.detection_context.attack_techniques
    assert "T1059" not in bundle.detection_context.attack_techniques
    assert "T1059" not in bundle.attack_techniques

    # 3. Explicit support mapping
    assert "T1548" in bundle.detection_context.attack_technique_support
    assert bundle.detection_context.attack_technique_support["T1548"] == ["ev_cand_A"]
    assert "T1059" not in bundle.detection_context.attack_technique_support


def test_detection_context_facts_are_supported_by_selected_evidence(sample_ticket: SecurityTicket):
    """EF-1.1 Invariant: Every fact in DetectionContext must have active support in supporting_evidence."""
    config = EvidenceFusionConfig(max_supporting_evidence=2)
    service = EvidenceFusionService(config=config)

    flat_results = [
        RetrievalResult(
            evidence_id="ev_1",
            source="mitre_attack",
            evidence_type="reference_knowledge",
            raw_value="T1548 Abuse Elevation Control Mechanism",
            normalized_value="T1548",
            retrieval_method="hybrid_rrf",
            raw_score=0.90,
            rank=1,
        ),
        RetrievalResult(
            evidence_id="ev_2",
            source="mitre_attack",
            evidence_type="reference_knowledge",
            raw_value="T1548.001 Setuid and Setgid",
            normalized_value="T1548.001",
            retrieval_method="hybrid_rrf",
            raw_score=0.85,
            rank=2,
        ),
        RetrievalResult(
            evidence_id="ev_3",
            source="mitre_attack",
            evidence_type="reference_knowledge",
            raw_value="T1059 Command Execution",
            normalized_value="T1059",
            retrieval_method="hybrid_rrf",
            raw_score=0.50,
            rank=3,
        ),
    ]

    bundle = service.fuse(ticket=sample_ticket, flat_results=flat_results)
    selected_ids = set(bundle.get_evidence_ids())

    # Only ev_1 and ev_2 selected
    assert selected_ids == {"ev_1", "ev_2"}

    # Every technique has active supporting evidence
    for tech, supp_eids in bundle.detection_context.attack_technique_support.items():
        assert len(supp_eids) > 0
        assert all(eid in selected_ids for eid in supp_eids)

    # Discarded candidate's technique is absent
    assert "T1059" not in bundle.detection_context.attack_techniques


def test_method_d_traversed_edges_are_marked_as_traversal(sample_ticket: SecurityTicket):
    """EF-1.1: Traversed edges passed from Method D must have context_origin = METHOD_D_TRAVERSAL."""
    service = EvidenceFusionService()
    prov = make_test_provenance()
    traversed_edge = KGEdge(
        edge_id="edge_traversal_001",
        source_id="evidence:ev_seed",
        target_id="canonical:T1548",
        relation_type=RelationType.EVIDENCE_REFERS_TO,
        confidence_tier=EdgeConfidenceTier.DETERMINISTIC,
        confidence=1.0,
        graph_scope=GraphScope.OPERATIONAL,
        provenance=prov,
    )

    flat_results = [
        RetrievalResult(
            evidence_id="ev_seed",
            source="mitre_attack",
            evidence_type="reference_knowledge",
            raw_value="Seed evidence T1548",
            normalized_value="T1548",
            retrieval_method="hybrid_rrf",
            raw_score=0.90,
            rank=1,
        )
    ]

    bundle = service.fuse(
        ticket=sample_ticket,
        flat_results=flat_results,
        traversed_edges=[traversed_edge],
    )

    traversed_items = bundle.get_traversed_graph_context()
    assert len(traversed_items) == 1
    assert traversed_items[0].context_origin == GraphContextOrigin.METHOD_D_TRAVERSAL
    assert traversed_items[0].source_node_id == "evidence:ev_seed"
    assert traversed_items[0].target_node_id == "canonical:T1548"


def test_local_runtime_edges_are_not_mislabeled_as_traversed(sample_ticket: SecurityTicket):
    """EF-1.1: Edges harvested from local graph neighborhood must be LOCAL_SUPPORTING_CONTEXT, NOT traversal."""
    service = EvidenceFusionService()
    prov = make_test_provenance()

    ev_node = EvidenceNode(
        node_id="evidence:ev_loc",
        evidence_id="ev_loc",
        raw_value="Local evidence",
        normalized_value="Local evidence",
        source="mitre_attack",
        evidence_type="reference_knowledge",
        evidence_role="reference_knowledge",
        provenance=prov.model_dump(),
    )

    edge = KGEdge(
        edge_id="edge_local_001",
        source_id="evidence:ev_loc",
        target_id="canonical:cat_01",
        relation_type=RelationType.EVIDENCE_REFERS_TO,
        confidence_tier=EdgeConfidenceTier.DETERMINISTIC,
        confidence=1.0,
        graph_scope=GraphScope.REFERENCE,
        provenance=prov,
    )

    rg = RuntimeKnowledgeGraph(
        nodes={ev_node.node_id: ev_node},
        edges={edge.edge_id: edge},
        outgoing={ev_node.node_id: [edge]},
        evidence_by_id={"ev_loc": ev_node},
    )

    flat_results = [
        RetrievalResult(
            evidence_id="ev_loc",
            source="mitre_attack",
            evidence_type="reference_knowledge",
            raw_value="Local evidence",
            normalized_value="Local evidence",
            retrieval_method="hybrid_rrf",
            raw_score=0.90,
            rank=1,
        )
    ]

    bundle = service.fuse(
        ticket=sample_ticket,
        flat_results=flat_results,
        runtime_graph=rg,
    )

    assert len(bundle.get_traversed_graph_context()) == 0
    local_items = bundle.get_local_supporting_context()
    assert len(local_items) == 1
    assert local_items[0].context_origin == GraphContextOrigin.LOCAL_SUPPORTING_CONTEXT
    assert bundle.fusion_metadata["graph_context_breakdown"]["METHOD_D_TRAVERSAL"] == 0
    assert bundle.fusion_metadata["graph_context_breakdown"]["LOCAL_SUPPORTING_CONTEXT"] == 1


def test_graph_context_only_references_selected_supporting_evidence_or_explicit_paths():
    """EF-1.1: Local graph edges are harvested ONLY for selected evidence, not discarded candidates."""
    config = EvidenceFusionConfig(max_supporting_evidence=1)
    service = EvidenceFusionService(config=config)
    prov = make_test_provenance()

    # Node 1 (selected)
    node1 = EvidenceNode(
        node_id="evidence:ev_sel",
        evidence_id="ev_sel",
        raw_value="Selected",
        normalized_value="Selected",
        source="mitre_attack",
        evidence_type="reference_knowledge",
        evidence_role="reference_knowledge",
        provenance=prov.model_dump(),
    )
    # Node 2 (discarded due to budget=1)
    node2 = EvidenceNode(
        node_id="evidence:ev_disc",
        evidence_id="ev_disc",
        raw_value="Discarded",
        normalized_value="Discarded",
        source="mitre_attack",
        evidence_type="reference_knowledge",
        evidence_role="reference_knowledge",
        provenance=prov.model_dump(),
    )

    edge1 = KGEdge(
        edge_id="e1",
        source_id="evidence:ev_sel",
        target_id="target_1",
        relation_type=RelationType.EVIDENCE_REFERS_TO,
        confidence_tier=EdgeConfidenceTier.DETERMINISTIC,
        confidence=1.0,
        graph_scope=GraphScope.OPERATIONAL,
        provenance=prov,
    )
    edge2 = KGEdge(
        edge_id="e2",
        source_id="evidence:ev_disc",
        target_id="target_2",
        relation_type=RelationType.EVIDENCE_REFERS_TO,
        confidence_tier=EdgeConfidenceTier.DETERMINISTIC,
        confidence=1.0,
        graph_scope=GraphScope.OPERATIONAL,
        provenance=prov,
    )

    rg = RuntimeKnowledgeGraph(
        nodes={node1.node_id: node1, node2.node_id: node2},
        edges={edge1.edge_id: edge1, edge2.edge_id: edge2},
        outgoing={node1.node_id: [edge1], node2.node_id: [edge2]},
        evidence_by_id={"ev_sel": node1, "ev_disc": node2},
    )

    flat_results = [
        RetrievalResult(evidence_id="ev_sel", source="mitre_attack", evidence_type="ref", raw_value="Sel", normalized_value="Sel", retrieval_method="rrf", raw_score=0.95, rank=1),
        RetrievalResult(evidence_id="ev_disc", source="mitre_attack", evidence_type="ref", raw_value="Disc", normalized_value="Disc", retrieval_method="rrf", raw_score=0.40, rank=2),
    ]

    ticket = {"ticket_id": "TICKET-NEIGHBOR-TEST", "title": "Test", "description": "Test"}
    bundle = service.fuse(ticket=ticket, flat_results=flat_results, runtime_graph=rg)

    # Only ev_sel was selected
    assert bundle.get_evidence_ids() == ["ev_sel"]

    # Graph context only includes e1 (for ev_sel), NOT e2 (for ev_disc)
    context_source_ids = [item.source_node_id for item in bundle.graph_context]
    assert "evidence:ev_sel" in context_source_ids
    assert "evidence:ev_disc" not in context_source_ids


def test_ticket_dict_with_expected_attack_ids_fails_closed():
    """EF-1.1: Ticket dict with expected_attack_ids must fail closed with ValueError."""
    service = EvidenceFusionService()
    ticket = {
        "ticket_id": "TICKET-POISON-001",
        "query_text": "Normal query",
        "expected_attack_ids": ["T1548"],
    }
    with pytest.raises(ValueError, match="strictly prohibited|must not contain evaluation fields"):
        service.fuse(ticket=ticket)


def test_ticket_dict_with_empty_evaluation_field_still_fails_closed():
    """EF-1.1: Ticket dict with empty evaluation field (e.g. expected_attack_ids: []) MUST still fail closed."""
    service = EvidenceFusionService()
    # 1. Empty list
    ticket_empty_list = {
        "ticket_id": "TICKET-POISON-002",
        "query_text": "Normal query",
        "expected_attack_ids": [],
    }
    with pytest.raises(ValueError, match="strictly prohibited|must not contain evaluation fields"):
        service.fuse(ticket=ticket_empty_list)

    # 2. None value
    ticket_none_val = {
        "ticket_id": "TICKET-POISON-003",
        "query_text": "Normal query",
        "target_evidence_ids": None,
    }
    with pytest.raises(ValueError, match="strictly prohibited|must not contain evaluation fields"):
        service.fuse(ticket=ticket_none_val)

    # 3. Benchmark labels key
    ticket_bench = {
        "ticket_id": "TICKET-POISON-004",
        "query_text": "Normal query",
        "benchmark_labels": [],
    }
    with pytest.raises(ValueError, match="strictly prohibited|must not contain evaluation fields"):
        service.fuse(ticket=ticket_bench)


def test_detection_context_attack_techniques_strictly_attack_ids_only():
    """EF-1.1 Contract: DetectionContext.attack_techniques must contain MITRE ATT&CK IDs only."""
    # Valid ATT&CK IDs
    valid_ctx = DetectionContext(attack_techniques=["T1548", "T1548.001", "T1059"])
    assert valid_ctx.attack_techniques == ["T1548", "T1548.001", "T1059"]

    # Invalid: technique names mixed into attack_techniques must raise ValueError
    with pytest.raises(ValueError, match="must contain MITRE ATT&CK IDs only"):
        DetectionContext(attack_techniques=["Abuse Elevation Control Mechanism"])

    with pytest.raises(ValueError, match="must contain MITRE ATT&CK IDs only"):
        DetectionContext(attack_techniques=["T1548", "Sudo and Sudo Caching"])


def test_support_consistency_validation_passed(sample_ticket: SecurityTicket):
    """EF-1.1: Invariant validation that support consistency checks pass and diagnostic metadata is populated."""
    service = EvidenceFusionService()
    flat_results = [
        RetrievalResult(
            evidence_id="ev_valid",
            source="mitre_attack",
            evidence_type="reference_knowledge",
            raw_value="T1548 Abuse Elevation Control Mechanism",
            normalized_value="T1548",
            retrieval_method="hybrid_rrf",
            raw_score=0.90,
            rank=1,
        )
    ]
    bundle = service.fuse(ticket=sample_ticket, flat_results=flat_results)

    assert bundle.fusion_metadata["context_support_validation_passed"] is True
    assert "unsupported_context_items_removed" in bundle.fusion_metadata
    assert bundle.fusion_metadata["unsupported_context_items_removed"] >= 0
    assert "graph_context_breakdown" in bundle.fusion_metadata


def test_fail_closed_on_expected_analytics_empty_list():
    """EF-1.1: Ticket containing expected_analytics=[] must fail closed by key presence."""
    service = EvidenceFusionService()
    ticket_dict = {
        "ticket_id": "TICKET-POISON-ANALYTICS",
        "query_text": "Normal query",
        "expected_analytics": [],
    }
    with pytest.raises(ValueError, match="strictly prohibited|must not contain evaluation fields"):
        service.fuse(ticket=ticket_dict)


def test_fail_closed_on_expected_log_sources_empty_list():
    """EF-1.1: Ticket containing expected_log_sources=[] must fail closed by key presence."""
    service = EvidenceFusionService()
    ticket_dict = {
        "ticket_id": "TICKET-POISON-LOGSOURCES",
        "query_text": "Normal query",
        "expected_log_sources": [],
    }
    with pytest.raises(ValueError, match="strictly prohibited|must not contain evaluation fields"):
        service.fuse(ticket=ticket_dict)


def test_fail_closed_on_ground_truth_label_none():
    """EF-1.1: Ticket containing ground_truth_label=None must fail closed by key presence."""
    service = EvidenceFusionService()
    ticket_dict = {
        "ticket_id": "TICKET-POISON-LABEL",
        "query_text": "Normal query",
        "ground_truth_label": None,
    }
    with pytest.raises(ValueError, match="strictly prohibited|must not contain evaluation fields"):
        service.fuse(ticket=ticket_dict)


def test_fail_closed_on_evaluation_keys_in_metadata_or_attributes():
    """EF-1.1: Evaluation keys in ticket metadata or ticket object attributes fail closed."""
    service = EvidenceFusionService()

    # 1. Ticket metadata dict containing evaluation key
    ticket_with_meta = {
        "ticket_id": "TICKET-POISON-META",
        "query_text": "Normal query",
        "metadata": {"expected_analytics": []},
    }
    with pytest.raises(ValueError, match="strictly prohibited|must not contain evaluation fields"):
        service.fuse(ticket=ticket_with_meta)

    # 2. Ticket object attribute containing evaluation key
    class PoisonTicket:
        ticket_id = "TICKET-POISON-OBJ"
        query_text = "Normal query"
        ground_truth_label = None

    with pytest.raises(ValueError, match="strictly prohibited|must not contain evaluation fields"):
        service.fuse(ticket=PoisonTicket())

    # 3. Kwarg presence
    with pytest.raises(ValueError, match="strictly prohibited|must not contain evaluation fields"):
        service.fuse(ticket={"ticket_id": "TICKET-1"}, expected_log_sources=[])
