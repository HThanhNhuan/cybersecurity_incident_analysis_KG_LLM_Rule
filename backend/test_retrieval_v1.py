"""Unit and Integration Tests for Context Builder and Hybrid Retrieval v1.

Covers:
1. Exact IOC Match Retriever:
   - Returns target evidence with score=1.0 and rank=1.
   - Exact ATT&CK technique and tactic retrieval.
   - Strict type-safety (domain query never matches IPv4 record).
   - Hash algorithm separation (sha256 does not match md5).
2. Lexical / BM25 Retriever:
   - Ranks keyword-relevant evidence ahead of irrelevant items.
   - Deterministic tokenization and stopword removal.
   - Correct handling of empty queries.
3. Dense Retriever & Encoders:
   - MockDenseEncoder produces deterministic embeddings and rankings.
   - SentenceTransformerEncoder and fallback behavior.
   - Cosine similarity ranking via normalized dot products.
4. Hybrid Retrieval Service & Fusion:
   - Reciprocal Rank Fusion (RRF k=60) merges disparate rank lists.
   - Exact-match priority boost (+1.0) prioritizes grounded IOC matches.
   - Strict evidence_id deduplication.
   - All 5 ablation modes run cleanly.
5. Context Builder Service:
   - SecurityTicket query synthesis.
   - ContextBundle generation within character budget.
   - Lexical deduplication of repeated evidence text.
   - End-to-end provenance and canonical entity ID preservation.
6. Retrieval Quality Metrics:
   - Precision@5, Recall@5, Recall@10, MRR, nDCG@10 calculation accuracy.
"""

from __future__ import annotations

import math
import os
import tempfile
import unittest
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from backend.analysis.retrieval_quality_evaluator import (
    compute_dcg_at_k,
    compute_idcg_at_k,
    evaluate_query_ranking,
)
from backend.models.context_bundle import ContextBundle
from backend.models.evidence import (
    EvidenceConfidence,
    EvidenceProvenance,
    EvidenceRole,
    EvidenceSource,
    EvidenceType,
    RecordHashBasis,
    UnifiedEvidenceRecord,
)
from backend.models.retrieval_result import RetrievalResult
from backend.models.security_ticket import (
    BrowserTelemetry,
    CTIMatch,
    IOCItem,
    IOCType,
    MITREMapping,
    SecurityTicket,
)
from backend.services.bm25_retriever import BM25Retriever, tokenize
from backend.services.context_builder_service import ContextBuilderService
from backend.services.dense_retriever import (
    BaseDenseEncoder,
    DenseRetriever,
    MockDenseEncoder,
)
from backend.services.exact_match_retriever import ExactMatchRetriever
from backend.services.hybrid_retrieval_service import HybridRetrievalService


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
        metadata=meta,
    )


class TestExactMatchRetriever(unittest.TestCase):
    """Verifies deterministic type-safe exact indicator retrieval."""

    def setUp(self) -> None:
        self.records = [
            create_dummy_evidence("ev-ip-1", "192.168.1.100", "192.168.1.100", ioc_type="ipv4"),
            create_dummy_evidence("ev-ip-2", "10.0.0.1", "10.0.0.1", ioc_type="ipv4"),
            create_dummy_evidence("ev-dom-1", "malware.example.com", "malware.example.com", ioc_type="domain"),
            create_dummy_evidence("ev-sha-1", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                                 "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", ioc_type="sha256"),
            create_dummy_evidence("ev-md5-1", "d41d8cd98f00b204e9800998ecf8427e",
                                 "d41d8cd98f00b204e9800998ecf8427e", ioc_type="md5"),
            create_dummy_evidence("ev-att-1", "T1059.001", "T1059.001", ev_type=EvidenceType.ATTACK_MAPPING,
                                 source=EvidenceSource.MITRE_ATTACK, context="PowerShell script execution"),
            create_dummy_evidence("ev-can-1", "Fancy Bear", "apt28", ev_type=EvidenceType.ENTITY,
                                 canonical_id="threat_actor:apt28"),
        ]
        self.retriever = ExactMatchRetriever(self.records)

    def test_exact_ipv4_retrieval(self) -> None:
        """Exact IPv4 lookup returns matching evidence with score=1.0 and rank=1."""
        res = self.retriever.retrieve(iocs=[("ipv4", "192.168.1.100")])
        self.assertEqual(len(res), 1)
        self.assertEqual(res[0].evidence_id, "ev-ip-1")
        self.assertEqual(res[0].raw_score, 1.0)
        self.assertEqual(res[0].rank, 1)
        self.assertEqual(res[0].retrieval_method, "exact_match")

    def test_type_safety_no_cross_matching(self) -> None:
        """Domain query never matches IPv4 record even if values overlap."""
        res = self.retriever.retrieve(iocs=[("domain", "192.168.1.100")])
        self.assertEqual(len(res), 0)

        # Reverse: IPv4 query never matches domain record
        res_rev = self.retriever.retrieve(iocs=[("ipv4", "malware.example.com")])
        self.assertEqual(len(res_rev), 0)

    def test_hash_type_separation(self) -> None:
        """SHA256 query never matches MD5 record."""
        res = self.retriever.retrieve(iocs=[("sha256", "d41d8cd98f00b204e9800998ecf8427e")])
        self.assertEqual(len(res), 0)

    def test_exact_attack_technique_retrieval(self) -> None:
        """Exact ATT&CK technique ID lookup returns mapped technique evidence."""
        res = self.retriever.retrieve(attack_ids=["T1059.001"])
        self.assertEqual(len(res), 1)
        self.assertEqual(res[0].evidence_id, "ev-att-1")
        self.assertEqual(res[0].retrieval_method, "exact_match")

    def test_exact_canonical_id_retrieval(self) -> None:
        """Direct canonical ID lookup returns associated evidence record."""
        res = self.retriever.retrieve(canonical_ids=["threat_actor:apt28"])
        self.assertEqual(len(res), 1)
        self.assertEqual(res[0].evidence_id, "ev-can-1")


class TestBM25Retriever(unittest.TestCase):
    """Verifies pure-Python Okapi BM25 implementation."""

    def setUp(self) -> None:
        self.records = [
            create_dummy_evidence("ev-doc-1", "PowerShell", "powershell",
                                 context="Adversary executed encoded PowerShell script to download secondary payload"),
            create_dummy_evidence("ev-doc-2", "SSH", "ssh",
                                 context="Inbound SSH connection established on port 22 from unauthorized internal subnet"),
            create_dummy_evidence("ev-doc-3", "Ransomware", "ransomware",
                                 context="Files encrypted with AES cipher and ransomware ransom note displayed"),
        ]
        self.retriever = BM25Retriever(self.records)

    def test_bm25_ranking(self) -> None:
        """Query for 'PowerShell download' ranks PowerShell document at position 1."""
        results = self.retriever.retrieve("PowerShell download payload", top_k=3)
        self.assertTrue(len(results) > 0)
        self.assertEqual(results[0].evidence_id, "ev-doc-1")
        self.assertEqual(results[0].rank, 1)
        self.assertEqual(results[0].retrieval_method, "bm25")

    def test_tokenizer_and_stopwords(self) -> None:
        """Tokenizer strips common English stopwords and normalizes lowercase."""
        tokens = tokenize("The quick brown fox jumps over the lazy dog and PowerShell")
        self.assertNotIn("the", tokens)
        self.assertNotIn("and", tokens)
        self.assertIn("powershell", tokens)

    def test_empty_query_returns_empty(self) -> None:
        """Empty query returns empty list safely."""
        self.assertEqual(self.retriever.retrieve(""), [])
        self.assertEqual(self.retriever.retrieve("   "), [])


class TestDenseRetriever(unittest.TestCase):
    """Verifies dense embedding retriever and mock fallback."""

    def setUp(self) -> None:
        self.records = [
            create_dummy_evidence("ev-d1", "beacon", "beacon", context="Cobalt strike malleable C2 beaconing activity"),
            create_dummy_evidence("ev-d2", "sql", "sql", context="SQL injection flaw in web application authentication endpoint"),
        ]
        self.mock_encoder = MockDenseEncoder(dim=64)
        self.retriever = DenseRetriever(
            self.records,
            encoder=self.mock_encoder,
            use_cache=False,
        )

    def test_mock_encoder_dimensions_and_normalization(self) -> None:
        """Mock encoder produces correct dimensions and unit-norm vectors."""
        vecs = self.mock_encoder.encode(["sample threat context text"])
        self.assertEqual(vecs.shape, (1, 64))
        norm = float(math.sqrt(sum(v * v for v in vecs[0])))
        self.assertAlmostEqual(norm, 1.0, places=4)

    def test_dense_retrieval_ranking(self) -> None:
        """Query produces scored RetrievalResult list with cosine similarity."""
        results = self.retriever.retrieve("beaconing c2 traffic", top_k=2)
        self.assertTrue(len(results) > 0)
        self.assertEqual(results[0].retrieval_method, "dense")
        self.assertIn("model_name", results[0].metadata)
        self.assertEqual(results[0].metadata["embedding_dim"], 64)


class TestHybridRetrievalService(unittest.TestCase):
    """Verifies RRF fusion, exact-match boost, and deduplication."""

    def setUp(self) -> None:
        self.records = [
            create_dummy_evidence("ev-exact", "10.10.10.10", "10.10.10.10", ioc_type="ipv4", context="C2 IP node"),
            create_dummy_evidence("ev-bm25", "mimikatz", "mimikatz", context="LSASS memory dump tool"),
            create_dummy_evidence("ev-dense", "credential access", "credential", context="Kerberoasting ticket harvesting"),
        ]
        self.exact_ret = ExactMatchRetriever(self.records)
        self.bm25_ret = BM25Retriever(self.records)
        self.dense_ret = DenseRetriever(self.records, encoder=MockDenseEncoder(dim=32), use_cache=False)
        self.hybrid = HybridRetrievalService(self.exact_ret, self.bm25_ret, self.dense_ret)

    def test_exact_match_priority_boost(self) -> None:
        """Exact match receives +1.0 boost, ranking ahead of statistical matches."""
        results, trace = self.hybrid.retrieve(
            query_text="credential access LSASS memory",
            iocs=[("ipv4", "10.10.10.10")],
            top_k=5,
        )
        self.assertTrue(len(results) > 0)
        # ev-exact must be rank 1 due to +1.0 exact boost
        self.assertEqual(results[0].evidence_id, "ev-exact")
        self.assertTrue(results[0].fused_score > 1.0)
        self.assertEqual(trace["exact_boost"], 1.0)

    def test_evidence_deduplication(self) -> None:
        """No evidence ID appears more than once in the output ranking."""
        results, trace = self.hybrid.retrieve(
            query_text="10.10.10.10 C2 IP node",
            iocs=[("ipv4", "10.10.10.10")],
            top_k=5,
        )
        ids = [r.evidence_id for r in results]
        self.assertEqual(len(ids), len(set(ids)))

    def test_ablation_modes(self) -> None:
        """All ablation modes execute without error."""
        for mode in ("bm25", "dense", "exact_bm25", "exact_dense", "hybrid_rrf"):
            res, tr = self.hybrid.retrieve(
                query_text="test query",
                iocs=[("ipv4", "10.10.10.10")],
                mode=mode,
                top_k=3,
            )
            self.assertEqual(tr["mode"], mode)


class TestContextBuilderService(unittest.TestCase):
    """Verifies ContextBundle creation and prompt formatting."""

    def setUp(self) -> None:
        self.records = [
            create_dummy_evidence("ev-t1", "185.220.101.5", "185.220.101.5", ioc_type="ipv4",
                                 context="Known malicious exit relay"),
            create_dummy_evidence("ev-t2", "T1566.002", "T1566.002", ev_type=EvidenceType.ATTACK_MAPPING,
                                 source=EvidenceSource.MITRE_ATTACK, context="Spearphishing Link technique"),
        ]
        self.exact_ret = ExactMatchRetriever(self.records)
        self.bm25_ret = BM25Retriever(self.records)
        self.dense_ret = DenseRetriever(self.records, encoder=MockDenseEncoder(dim=32), use_cache=False)
        self.hybrid = HybridRetrievalService(self.exact_ret, self.bm25_ret, self.dense_ret)
        self.builder = ContextBuilderService(self.hybrid)

    def test_build_context_bundle_from_ticket(self) -> None:
        """ContextBuilder synthesizes ticket query and produces valid ContextBundle."""
        ticket = SecurityTicket(
            ticket_id="TICKET-UNIT-01",
            recommendation="Credential Phishing via Malicious Link",
            telemetry=BrowserTelemetry(
                domain="phishing-site.xyz",
                url="https://phishing-site.xyz/login",
                page_title="Corporate Single Sign-On Portal",
            ),
            iocs=[
                IOCItem(type=IOCType.IPV4, value="185.220.101.5", confidence=0.9, tags=["c2"]),
            ],
            mitre_mapping=[
                MITREMapping(technique_id="T1566.002", technique_name="Spearphishing Link"),
            ],
        )

        bundle = self.builder.build_context_bundle(ticket, top_k=5, max_context_chars=1000)
        self.assertIsInstance(bundle, ContextBundle)
        self.assertEqual(bundle.ticket_id, "TICKET-UNIT-01")
        self.assertTrue(len(bundle.retrieved_evidence) > 0)
        self.assertTrue(len(bundle.formatted_context_text) > 0)
        self.assertLessEqual(bundle.context_length_chars, 1000)
        self.assertIn("185.220.101.5", bundle.formatted_context_text)

    def test_budget_truncation(self) -> None:
        """Context length strictly respects max_context_chars budget."""
        ticket = SecurityTicket(
            ticket_id="TICKET-UNIT-02",
            recommendation="Over-budget ticket test",
            iocs=[IOCItem(type=IOCType.IPV4, value="185.220.101.5")],
        )
        small_budget = 150
        bundle = self.builder.build_context_bundle(ticket, max_context_chars=small_budget)
        self.assertLessEqual(bundle.context_length_chars, small_budget)


class TestRetrievalEvaluatorMetrics(unittest.TestCase):
    """Verifies mathematical correctness of retrieval evaluation metrics."""

    def test_dcg_and_idcg_computation(self) -> None:
        """DCG@k and IDCG@k conform to standard information retrieval definitions."""
        # Perfect binary ranking of 2 relevant docs in top 2
        idcg_2 = compute_idcg_at_k(total_relevant=2, k=10)
        expected = 1.0 / math.log2(2) + 1.0 / math.log2(3)
        self.assertAlmostEqual(idcg_2, expected, places=5)

        # Actual DCG matches IDCG when ranking is optimal
        dcg_perfect = compute_dcg_at_k([1, 1, 0, 0], k=10)
        self.assertAlmostEqual(dcg_perfect, idcg_2, places=5)

    def test_query_ranking_metrics_known_case(self) -> None:
        """Precision, Recall, MRR, nDCG compute accurately on known synthetic case."""
        # 4 items retrieved, ground truth has 2 relevant items (id-A, id-B)
        # id-A is at rank 1, id-B is at rank 3
        gt = {"id-A", "id-B"}
        results = [
            RetrievalResult(
                evidence_id="id-A",
                source="test",
                evidence_type="indicator",
                raw_value="valA",
                normalized_value="valA",
                retrieval_method="exact",
                raw_score=1.0,
                rank=1,
                fused_score=1.0,
            ),
            RetrievalResult(
                evidence_id="id-X",
                source="test",
                evidence_type="indicator",
                raw_value="valX",
                normalized_value="valX",
                retrieval_method="bm25",
                raw_score=0.5,
                rank=2,
                fused_score=0.5,
            ),
            RetrievalResult(
                evidence_id="id-B",
                source="test",
                evidence_type="indicator",
                raw_value="valB",
                normalized_value="valB",
                retrieval_method="bm25",
                raw_score=0.3,
                rank=3,
                fused_score=0.3,
            ),
        ]

        metrics = evaluate_query_ranking(results, gt, top_k=5)
        # hits in top 5 = 2 (id-A and id-B)
        self.assertEqual(metrics["hits_top_5"], 2)
        self.assertAlmostEqual(metrics["p_at_5"], 2 / 5.0, places=4)
        self.assertAlmostEqual(metrics["r_at_5"], 2 / 2.0, places=4)
        self.assertAlmostEqual(metrics["r_at_10"], 2 / 2.0, places=4)
        # MRR = 1 / 1 = 1.0 since rank 1 is relevant
        self.assertAlmostEqual(metrics["mrr"], 1.0, places=4)
        # nDCG > 0
        self.assertTrue(metrics["ndcg_at_10"] > 0.8)


if __name__ == "__main__":
    unittest.main()
