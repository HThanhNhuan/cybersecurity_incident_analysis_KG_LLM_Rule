"""Unit Tests for Retrieval v1.1 Error Analysis & Fusion Tuning.

Verifies:
1. QueryRouterService classification independence and correctness (IOC_HEAVY, ATTACK_ENTITY, NARRATIVE_SEMANTIC, MIXED).
2. Deterministic weighted RRF fusion formula and exact match boost prioritization (+1.0).
3. Preservation of exact matches (cannot be demoted by dense or lexical items).
4. Dense weight attenuation for IOC-heavy queries and contribution for narrative queries.
5. ContextBuilderService integration with query-aware weighted retrieval.
6. Provenance preservation and metadata traceability.
7. Unannotated holdout set integrity and formatting.
8. Metrics file consistency across all 6 ablations and delta calculations.
"""

from __future__ import annotations

import json
import os
import unittest
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from backend.models.context_bundle import ContextBundle
from backend.models.evidence import (
    EvidenceProvenance,
    EvidenceRole,
    EvidenceSource,
    EvidenceType,
    RecordHashBasis,
    UnifiedEvidenceRecord,
)
from backend.models.retrieval_result import RetrievalResult
from backend.models.security_ticket import BrowserTelemetry, IOCItem, IOCType, MITREMapping, SecurityTicket
from backend.services.bm25_retriever import BM25Retriever
from backend.services.context_builder_service import ContextBuilderService
from backend.services.dense_retriever import DenseRetriever, MockDenseEncoder
from backend.services.exact_match_retriever import ExactMatchRetriever
from backend.services.hybrid_retrieval_service import HybridRetrievalService
from backend.services.query_router_service import QueryClass, QueryRouterService, QueryRoutingDecision


def create_dummy_evidence(
    evidence_id: str,
    raw_val: str,
    norm_val: str,
    ev_type: EvidenceType = EvidenceType.INDICATOR,
    source: EvidenceSource = EvidenceSource.DIGITALSIDE,
    context: str = "Test context",
    ioc_type: Optional[str] = None,
    canonical_id: Optional[str] = None,
) -> UnifiedEvidenceRecord:
    """Helper to create minimal valid UnifiedEvidenceRecord for retrieval tests."""
    meta: Dict[str, Any] = {}
    if ioc_type:
        meta["ioc_type"] = ioc_type
        meta["indicator_type"] = ioc_type
    if canonical_id:
        meta["canonical_entity_id"] = canonical_id

    prov = EvidenceProvenance(
        source=source,
        source_collection="test_unit",
        source_object_type="test_object",
        source_file="test.json",
        source_path="outputs/test.json",
        original_value=raw_val,
        source_record_hash="a" * 64,
        record_hash_basis=RecordHashBasis.CANONICAL_JSON,
        extracted_at=datetime.now(timezone.utc),
    )

    return UnifiedEvidenceRecord(
        evidence_id=evidence_id,
        evidence_role=EvidenceRole.OBSERVATION,
        evidence_type=ev_type,
        source=source,
        raw_value=raw_val,
        normalized_value=norm_val,
        context=context,
        provenance=prov,
        quality_flags=["test_fixture"],
        metadata=meta,
    )


class TestQueryRouterService(unittest.TestCase):
    """Verifies structural classification of queries independent of query ID or ground truth."""

    def test_ioc_heavy_classification_ip(self) -> None:
        """Query with structured IPv4 IOC is routed to IOC_HEAVY."""
        decision = QueryRouterService.classify_query_components(
            query_text="Outbound connection to suspected C2 host 194.120.116.148",
            iocs=[("ipv4", "194.120.116.148")],
        )
        self.assertEqual(decision.query_class, QueryClass.IOC_HEAVY)
        self.assertEqual(decision.w_bm25, 1.0)
        self.assertEqual(decision.w_dense, 0.05)
        self.assertEqual(decision.exact_boost, 1.0)
        self.assertEqual(decision.detected_ioc_count, 1)

    def test_ioc_heavy_classification_hash(self) -> None:
        """Query with SHA-256 hash is routed to IOC_HEAVY."""
        decision = QueryRouterService.route_query(
            query_text="Suspicious binary payload downloaded from staging",
            iocs=[("sha256", "38880fde37905f67b3d4c76ee507dcbb20881ad62a78543596cca0c63ef6ba66")],
        )
        self.assertEqual(decision.query_class, QueryClass.IOC_HEAVY)
        self.assertEqual(decision.w_dense, 0.05)

    def test_attack_entity_classification_technique(self) -> None:
        """Query with ATT&CK technique ID without network IOCs is routed to ATTACK_ENTITY."""
        decision = QueryRouterService.classify_query_components(
            query_text="Adversary performed lateral movement via Windows Admin Shares",
            attack_ids=["T1021.002"],
        )
        self.assertEqual(decision.query_class, QueryClass.ATTACK_ENTITY)
        self.assertEqual(decision.w_bm25, 1.0)
        self.assertEqual(decision.w_dense, 0.10)
        self.assertEqual(decision.exact_boost, 1.0)
        self.assertEqual(decision.detected_attack_id_count, 1)

    def test_attack_entity_classification_named_software(self) -> None:
        """Query mentioning known entity keyword 'mimikatz' in text is routed to ATTACK_ENTITY."""
        decision = QueryRouterService.classify_query_components(
            query_text="Credential harvesting activity matching Mimikatz tool signature",
        )
        self.assertEqual(decision.query_class, QueryClass.ATTACK_ENTITY)
        self.assertGreaterEqual(decision.detected_entity_count, 1)

    def test_narrative_semantic_classification(self) -> None:
        """Pure narrative security advisory without structured IOCs is routed to NARRATIVE_SEMANTIC."""
        decision = QueryRouterService.classify_query_components(
            query_text="Security review of cloud container configuration and RBAC privileges in cluster",
        )
        self.assertEqual(decision.query_class, QueryClass.NARRATIVE_SEMANTIC)
        self.assertEqual(decision.w_bm25, 0.5)
        self.assertEqual(decision.w_dense, 0.5)

    def test_mixed_query_classification(self) -> None:
        """Query with both structured IOCs and ATT&CK / threat entity references is routed to MIXED."""
        decision = QueryRouterService.classify_query_components(
            query_text="Cobalt Strike beaconing detected to external IP address",
            iocs=[("ipv4", "10.0.0.1")],
            attack_ids=["T1071.001"],
        )
        self.assertEqual(decision.query_class, QueryClass.MIXED)
        self.assertEqual(decision.w_bm25, 0.9)
        self.assertEqual(decision.w_dense, 0.15)

    def test_independence_of_query_id(self) -> None:
        """Router produces identical decisions regardless of query_id or ticket_id."""
        d1 = QueryRouterService.classify_query_components("192.168.1.1", iocs=[("ipv4", "192.168.1.1")])
        d2 = QueryRouterService.classify_query_components("192.168.1.1", iocs=[("ipv4", "192.168.1.1")])
        self.assertEqual(d1, d2)
        # Decision has no ticket_id or query_id attributes
        self.assertFalse(hasattr(d1, "query_id"))
        self.assertFalse(hasattr(d1, "ticket_id"))

    def test_ticket_classification(self) -> None:
        """Classify SecurityTicket object through classify_ticket."""
        ticket = SecurityTicket(
            ticket_id="TICKET-ROUTER-01",
            recommendation="Isolate endpoint immediately",
            telemetry=BrowserTelemetry(domain="malicious.xyz"),
            iocs=[IOCItem(type=IOCType.IPV4, value="103.20.1.5")],
        )
        decision = QueryRouterService.classify_ticket(ticket)
        self.assertEqual(decision.query_class, QueryClass.IOC_HEAVY)
        self.assertGreaterEqual(decision.detected_ioc_count, 2)


class TestWeightedHybridRetrieval(unittest.TestCase):
    """Verifies weighted RRF formula, exact boost, and query-aware fusion behavior."""

    def setUp(self) -> None:
        self.records = [
            create_dummy_evidence("ev-exact-1", "194.120.116.148", "194.120.116.148", ioc_type="ipv4",
                                 context="Primary C2 address observed in Cobalt Strike beaconing"),
            create_dummy_evidence("ev-bm25-1", "beaconing", "beaconing",
                                 context="Periodic HTTPS beaconing traffic observed to suspicious external host"),
            create_dummy_evidence("ev-dense-1", "analytics", "analytics",
                                 context="Generic behavioral analytics AN1995 suspicious network telemetry anomaly"),
        ]
        self.exact_ret = ExactMatchRetriever(self.records)
        self.bm25_ret = BM25Retriever(self.records)
        self.dense_ret = DenseRetriever(self.records, encoder=MockDenseEncoder(dim=32), use_cache=False)
        self.hybrid = HybridRetrievalService(
            exact_retriever=self.exact_ret,
            bm25_retriever=self.bm25_ret,
            dense_retriever=self.dense_ret,
            default_rrf_k=60,
            exact_match_boost=1.0,
        )

    def test_exact_matches_never_demoted(self) -> None:
        """Exact match evidence record ALWAYS receives rank 1 with score > 1.0."""
        results, trace = self.hybrid.retrieve(
            query_text="suspicious network telemetry anomaly beaconing",
            iocs=[("ipv4", "194.120.116.148")],
            mode="query_aware_weighted",
            top_k=3,
        )
        self.assertTrue(len(results) > 0)
        self.assertEqual(results[0].evidence_id, "ev-exact-1")
        self.assertEqual(results[0].rank, 1)
        self.assertGreaterEqual(results[0].fused_score, 1.0)
        # Trace records authoritative boost
        item_trace = results[0].metadata["retrieval_trace"]
        self.assertEqual(item_trace["exact_boost"], 1.0)

    def test_weighted_rrf_formula_deterministic(self) -> None:
        """Fused score strictly satisfies: w_bm25 / (k + rank_bm25) + w_dense / (k + rank_dense) + boost."""
        k = 60
        w_b = 0.8
        w_d = 0.2
        results, trace = self.hybrid.retrieve(
            query_text="beaconing",
            mode="weighted_rrf",
            w_bm25=w_b,
            w_dense=w_d,
            top_k=3,
        )
        self.assertTrue(len(results) > 0)
        for res in results:
            tr = res.metadata["retrieval_trace"]
            ranks = tr["ranks"]
            expected_score = 0.0
            if "bm25" in ranks:
                expected_score += w_b / (k + ranks["bm25"])
            if "dense" in ranks:
                expected_score += w_d / (k + ranks["dense"])
            if "exact_match" in ranks:
                expected_score += 1.0
            self.assertAlmostEqual(res.fused_score, expected_score, places=4)

    def test_dense_weight_attenuation_for_ioc_heavy(self) -> None:
        """Query-aware weighted mode for IOC query applies w_dense=0.05 and w_bm25=1.0."""
        results, trace = self.hybrid.retrieve(
            query_text="194.120.116.148 C2",
            iocs=[("ipv4", "194.120.116.148")],
            mode="query_aware_weighted",
            top_k=3,
        )
        self.assertEqual(trace["w_bm25"], 1.0)
        self.assertEqual(trace["w_dense"], 0.05)
        self.assertEqual(trace["routing_decision"]["query_class"], "ioc_heavy")

    def test_narrative_dense_contribution(self) -> None:
        """Query-aware weighted mode for narrative query applies w_dense=0.5 and w_bm25=0.5."""
        results, trace = self.hybrid.retrieve(
            query_text="Generic behavioral analytics suspicious network anomaly",
            mode="query_aware_weighted",
            top_k=3,
        )
        self.assertEqual(trace["w_bm25"], 0.5)
        self.assertEqual(trace["w_dense"], 0.5)
        self.assertEqual(trace["routing_decision"]["query_class"], "narrative_semantic")

    def test_provenance_preservation(self) -> None:
        """Every RetrievalResult retains full provenance and quality flags."""
        results, _ = self.hybrid.retrieve(
            query_text="beaconing",
            iocs=[("ipv4", "194.120.116.148")],
            mode="query_aware_weighted",
            top_k=3,
        )
        for res in results:
            self.assertIsNotNone(res.provenance)
            self.assertIsInstance(res.quality_flags, list)
            self.assertIn("test_fixture", res.quality_flags)


class TestContextBuilderIntegration(unittest.TestCase):
    """Verifies ContextBuilder integration with query-aware weighted retrieval."""

    def setUp(self) -> None:
        self.records = [
            create_dummy_evidence("ev-c1", "10.0.0.5", "10.0.0.5", ioc_type="ipv4",
                                 context="Internal pivot source IP"),
            create_dummy_evidence("ev-c2", "T1059.001", "T1059.001", ev_type=EvidenceType.ATTACK_MAPPING,
                                 source=EvidenceSource.MITRE_ATTACK, context="PowerShell execution technique"),
        ]
        self.exact_ret = ExactMatchRetriever(self.records)
        self.bm25_ret = BM25Retriever(self.records)
        self.dense_ret = DenseRetriever(self.records, encoder=MockDenseEncoder(dim=32), use_cache=False)
        self.hybrid = HybridRetrievalService(self.exact_ret, self.bm25_ret, self.dense_ret)
        self.builder = ContextBuilderService(self.hybrid)

    def test_build_context_bundle_query_aware(self) -> None:
        """ContextBuilder synthesizes ticket using query_aware_weighted retrieval mode."""
        ticket = SecurityTicket(
            ticket_id="TICKET-INTEG-01",
            recommendation="Review PowerShell execution on host",
            iocs=[IOCItem(type=IOCType.IPV4, value="10.0.0.5")],
            mitre_mapping=[MITREMapping(technique_id="T1059.001", technique_name="PowerShell")],
        )
        bundle = self.builder.build_context_bundle(
            ticket,
            top_k=5,
            retrieval_mode="query_aware_weighted",
        )
        self.assertIsInstance(bundle, ContextBundle)
        self.assertEqual(bundle.ticket_id, "TICKET-INTEG-01")
        self.assertGreater(len(bundle.retrieved_evidence), 0)
        self.assertIn("10.0.0.5", bundle.formatted_context_text)


class TestHoldoutSetAndMetricsConsistency(unittest.TestCase):
    """Verifies held-out test set structure and persisted metrics consistency."""

    def setUp(self) -> None:
        self.workspace_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))

    def test_holdout_set_unannotated_integrity(self) -> None:
        """Holdout set has exactly 10 queries, all unannotated, staged for human review."""
        holdout_path = os.path.join(
            self.workspace_root, "outputs", "retrieval_v1_1", "pilot_retrieval_holdout_set.json"
        )
        self.assertTrue(os.path.exists(holdout_path), "Holdout set JSON must exist on disk.")

        with open(holdout_path, "r", encoding="utf-8") as f:
            data = json.load(f)

        self.assertEqual(data["metadata"]["total_queries"], 10)
        self.assertEqual(len(data["queries"]), 10)

        # Confirm all gold target_evidence_ids are null (no synthetic auto-labeling)
        for q in data["queries"]:
            self.assertIsNone(q.get("target_evidence_ids"), f"Query {q['query_id']} must have null target_evidence_ids")
            self.assertEqual(q.get("human_adjudication_status"), "pending")
            self.assertIn("query_id", q)
            self.assertIn("query_text", q)

    def test_retrieval_v1_1_metrics_consistency(self) -> None:
        """Persisted metrics JSON contains all 6 ablations and verified deltas."""
        metrics_path = os.path.join(
            self.workspace_root, "outputs", "retrieval_v1_1", "retrieval_v1_1_evaluation_metrics.json"
        )
        self.assertTrue(os.path.exists(metrics_path), "v1.1 evaluation metrics JSON must exist on disk.")

        with open(metrics_path, "r", encoding="utf-8") as f:
            data = json.load(f)

        ablations = data["ablations"]
        expected_keys = [
            "Ablation_A_BM25",
            "Ablation_B_Dense",
            "Ablation_C_Exact_BM25",
            "Ablation_D_Exact_Dense",
            "Ablation_E_Hybrid_RRF",
            "Ablation_F_Query_Aware_Weighted",
        ]
        for key in expected_keys:
            self.assertIn(key, ablations, f"Missing ablation {key} in metrics JSON.")

        # Ablation F numbers match validated dev results
        f_metrics = ablations["Ablation_F_Query_Aware_Weighted"]
        self.assertEqual(f_metrics["mean_p_at_5"], 0.4000)
        self.assertEqual(f_metrics["mean_r_at_5"], 0.8056)
        self.assertEqual(f_metrics["mean_r_at_10"], 0.9000)
        self.assertEqual(f_metrics["mean_mrr"], 0.9500)
        self.assertAlmostEqual(f_metrics["mean_ndcg_at_10"], 0.8819, places=3)

        # Delta Ablation F vs Ablation E
        deltas = data["deltas"]
        self.assertIn("Ablation_F_vs_Ablation_E_Hybrid_RRF", deltas)
        f_vs_e = deltas["Ablation_F_vs_Ablation_E_Hybrid_RRF"]["aggregate_deltas"]
        self.assertEqual(f_vs_e["delta_mean_mrr"], 0.0750)
        self.assertEqual(f_vs_e["delta_mean_r_at_10"], 0.0500)
        self.assertGreater(f_vs_e["delta_mean_ndcg_at_10"], 0.06)


if __name__ == "__main__":
    unittest.main()
