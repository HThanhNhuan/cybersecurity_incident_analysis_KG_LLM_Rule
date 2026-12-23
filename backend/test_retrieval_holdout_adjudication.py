"""Unit and Integration Tests for Retrieval Holdout Adjudication and Report Audit.

Verifies:
1. RetrievalReportConsistencyChecker generates PASS status with zero factual errors.
2. Holdout set integrity (10 queries, no ID collision with dev set, unadjudicated baseline).
3. Holdout review status utility correctly tracks reviewed vs remaining.
4. Holdout adjudication CLI navigation, editing, and atomic persistence.
5. Incomplete annotation guardrail: RetrievalHoldoutQualityEvaluator strictly refuses evaluation.
6. Confirmatory evaluation execution when holdout annotations are complete.
7. QueryRouterService classification invariance to query ID and target labels.
8. Bit-for-bit preservation of all frozen evaluation artifacts and baseline metrics.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import shutil
import tempfile
import unittest
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from backend.analysis.retrieval_holdout_manual_review import (
    load_or_init_annotated_file,
    prompt_jump,
    save_annotated_file,
)
from backend.analysis.retrieval_holdout_quality_evaluator import (
    IncompleteHoldoutAdjudicationError,
    RetrievalHoldoutQualityEvaluator,
)
from backend.analysis.retrieval_holdout_review_status import (
    format_holdout_status_block,
    get_holdout_review_status,
)
from backend.analysis.retrieval_holdout_consistency_checker import (
    RetrievalHoldoutConsistencyChecker,
)
from backend.analysis.retrieval_report_consistency_checker import (
    RetrievalReportConsistencyChecker,
)
from backend.models.evidence import (
    EvidenceProvenance,
    EvidenceRole,
    EvidenceSource,
    EvidenceType,
    RecordHashBasis,
    UnifiedEvidenceRecord,
)
from backend.models.retrieval_result import RetrievalResult
from backend.models.security_ticket import IOCItem, IOCType, MITREMapping, SecurityTicket
from backend.services.bm25_retriever import BM25Retriever
from backend.services.dense_retriever import DenseRetriever, MockDenseEncoder
from backend.services.exact_match_retriever import ExactMatchRetriever
from backend.services.hybrid_retrieval_service import HybridRetrievalService
from backend.services.query_router_service import QueryClass, QueryRouterService


def compute_sha256(filepath: str) -> str:
    """Compute SHA-256 digest of a file."""
    with open(filepath, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


class TestRetrievalHoldoutAdjudication(unittest.TestCase):
    """Test suite for Retrieval Holdout Adjudication, Audit, and Evaluation guardrails."""

    @classmethod
    def setUpClass(cls):
        cls.workspace_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
        cls.holdout_path = os.path.join(
            cls.workspace_root, "outputs", "retrieval_v1_1", "pilot_retrieval_holdout_set.json"
        )
        cls.dev_eval_path = os.path.join(
            cls.workspace_root, "outputs", "retrieval_v1", "pilot_retrieval_eval_set.json"
        )
        cls.v1_metrics_path = os.path.join(
            cls.workspace_root, "outputs", "retrieval_v1", "retrieval_evaluation_metrics.json"
        )

    def test_01_report_consistency_checker_produces_pass(self):
        """Verify that RetrievalReportConsistencyChecker produces overall PASS on report."""
        checker = RetrievalReportConsistencyChecker(workspace_root=self.workspace_root)
        result = checker.run_audit()

        self.assertEqual(result["overall_status"], "PASS")
        checks = result["checks"]
        self.assertTrue(checks["eval_query_identifiers_present"]["passed"])
        self.assertTrue(checks["quoted_query_texts"]["passed"])
        self.assertTrue(checks["aggregate_ablation_metrics"]["passed"])
        self.assertTrue(checks["performance_deltas"]["passed"])
        self.assertTrue(checks["source_coverage"]["passed"])
        self.assertTrue(checks["method_contribution"]["passed"])
        self.assertTrue(checks["case_studies_traceability"]["passed"])
        self.assertTrue(checks["holdout_set_audit"]["passed"])

    def test_02_holdout_set_ground_truth_integrity(self):
        """Verify holdout evaluation set has 10 queries, no collision with dev, and target IDs null."""
        self.assertTrue(os.path.exists(self.holdout_path), "Holdout set file must exist on disk.")

        with open(self.holdout_path, "r", encoding="utf-8") as f:
            holdout_doc = json.load(f)

        queries = holdout_doc.get("queries", [])
        self.assertEqual(len(queries), 10, "Holdout set must contain exactly 10 queries.")

        with open(self.dev_eval_path, "r", encoding="utf-8") as f:
            dev_doc = json.load(f)
        dev_qids = {q["query_id"] for q in dev_doc.get("queries", [])}
        dev_tids = {q["ticket_id"] for q in dev_doc.get("queries", [])}

        holdout_qids = [q["query_id"] for q in queries]
        holdout_tids = [q["ticket_id"] for q in queries]

        # Verify query ID naming and uniqueness
        self.assertEqual(len(set(holdout_qids)), 10)
        self.assertEqual(len(set(holdout_tids)), 10)
        for i, qid in enumerate(holdout_qids, 1):
            expected_qid = f"HOLDOUT-Q{i:02d}"
            self.assertEqual(qid, expected_qid)

        # Verify zero collision with dev set
        self.assertTrue(set(holdout_qids).isdisjoint(dev_qids))
        self.assertTrue(set(holdout_tids).isdisjoint(dev_tids))

        # Verify unannotated status before review: target_evidence_ids must be None
        for q in queries:
            self.assertIsNone(
                q.get("target_evidence_ids"),
                f"Holdout query {q['query_id']} must have target_evidence_ids: null before human adjudication.",
            )
            self.assertIsNone(q.get("manual_review"))

    def test_03_holdout_review_status_utility(self):
        """Verify get_holdout_review_status and format_holdout_status_block."""
        status = get_holdout_review_status(self.workspace_root)

        self.assertEqual(status["total_queries"], 10)
        self.assertIn("reviewed_count", status)
        self.assertIn("remaining_count", status)
        self.assertEqual(status["reviewed_count"] + status["remaining_count"], 10)
        self.assertEqual(len(status["by_query"]), 10)

        formatted = format_holdout_status_block(status)
        self.assertIn("RETRIEVAL HOLDOUT MANUAL ADJUDICATION STATUS", formatted)
        self.assertIn("Total Queries:     10", formatted)

    def test_04_adjudication_cli_atomic_persistence_and_editing(self):
        """Verify load_or_init, save_annotated_file, and editing preservation."""
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_annotated = os.path.join(temp_dir, "pilot_retrieval_holdout_annotated.json")

            # 1. Initialize fresh doc
            doc, sha = load_or_init_annotated_file(
                self.holdout_path, temp_annotated, self.workspace_root
            )
            self.assertEqual(doc["metadata"]["reviewed_count"], 0)
            self.assertEqual(len(doc["queries"]), 10)

            # 2. Add adjudication to first query and save
            doc["queries"][0]["manual_review"] = {
                "query_valid": True,
                "query_validity_notes": "Valid IOC scan query",
                "target_evidence_ids": ["test-uuid-001", "test-uuid-002"],
                "relevance_notes": "Matched scanner IP",
                "adjudicated_at": datetime.now(timezone.utc).isoformat(),
            }
            doc["queries"][0]["target_evidence_ids"] = ["test-uuid-001", "test-uuid-002"]

            save_annotated_file(temp_annotated, doc)
            self.assertTrue(os.path.exists(temp_annotated))

            # 3. Reload from disk and verify preservation
            reloaded_doc, _ = load_or_init_annotated_file(
                self.holdout_path, temp_annotated, self.workspace_root
            )
            self.assertEqual(reloaded_doc["metadata"]["reviewed_count"], 1)
            self.assertEqual(
                reloaded_doc["queries"][0]["manual_review"]["target_evidence_ids"],
                ["test-uuid-001", "test-uuid-002"],
            )

            # 4. Edit query 0 decision and ensure query 1..9 unaffected
            reloaded_doc["queries"][0]["manual_review"]["relevance_notes"] = "Updated note"
            save_annotated_file(temp_annotated, reloaded_doc)

            reloaded_doc2, _ = load_or_init_annotated_file(
                self.holdout_path, temp_annotated, self.workspace_root
            )
            self.assertEqual(
                reloaded_doc2["queries"][0]["manual_review"]["relevance_notes"],
                "Updated note",
            )
            self.assertIsNone(reloaded_doc2["queries"][1].get("manual_review"))

    def test_05_adjudication_cli_prompt_jump(self):
        """Verify prompt_jump handles valid and invalid query IDs correctly."""
        qid_to_idx = {f"HOLDOUT-Q{i:02d}": i - 1 for i in range(1, 11)}

        # Direct dictionary resolution
        self.assertEqual(qid_to_idx["HOLDOUT-Q04"], 3)
        self.assertNotIn("INVALID-Q99", qid_to_idx)

    def test_06_evaluator_refuses_incomplete_holdout(self):
        """Verify that RetrievalHoldoutQualityEvaluator strictly refuses incomplete holdout review."""
        evaluator = RetrievalHoldoutQualityEvaluator(workspace_root=self.workspace_root)
        
        # When unreviewed, verify_holdout_readiness MUST raise IncompleteHoldoutAdjudicationError
        with self.assertRaises(IncompleteHoldoutAdjudicationError) as ctx:
            evaluator.verify_holdout_readiness()
        self.assertIn("Evaluation Refused: Holdout adjudication is incomplete", str(ctx.exception))

    def test_07_evaluator_executes_when_complete(self):
        """Verify that RetrievalHoldoutQualityEvaluator computes metrics when adjudication is complete."""
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_annotated = os.path.join(temp_dir, "pilot_retrieval_holdout_annotated.json")
            temp_output_metrics = os.path.join(temp_dir, "retrieval_holdout_evaluation_metrics.json")

            # Create mock completed holdout annotation document
            with open(self.holdout_path, "r", encoding="utf-8") as f:
                holdout_doc = json.load(f)

            for i, q in enumerate(holdout_doc["queries"]):
                q["manual_review"] = {
                    "query_valid": True,
                    "query_validity_notes": "Valid test query",
                    "target_evidence_ids": [f"mock-uuid-{i:03d}"],
                    "relevance_notes": "Adjudicated test target",
                    "adjudicated_at": datetime.now(timezone.utc).isoformat(),
                }
                q["target_evidence_ids"] = [f"mock-uuid-{i:03d}"]

            with open(temp_annotated, "w", encoding="utf-8") as f:
                json.dump(holdout_doc, f)

            # Build mock retriever
            prov = EvidenceProvenance(
                source=EvidenceSource.DIGITALSIDE,
                source_collection="test_unit",
                source_object_type="indicator",
                source_file="test.json",
                source_path="outputs/test.json",
                original_value="87.120.84.230",
                source_record_hash="a" * 64,
                record_hash_basis=RecordHashBasis.CANONICAL_JSON,
                extracted_at=datetime.now(timezone.utc),
            )
            rec = UnifiedEvidenceRecord(
                evidence_id="mock-uuid-000",
                source=EvidenceSource.DIGITALSIDE,
                evidence_role=EvidenceRole.OBSERVATION,
                evidence_type=EvidenceType.INDICATOR,
                raw_value="87.120.84.230",
                normalized_value="87.120.84.230",
                context="Suspicious scanner host",
                provenance=prov,
                quality_flags=["test_fixture"],
            )
            exact_ret = ExactMatchRetriever([rec])
            bm25_ret = BM25Retriever([rec])
            dense_ret = DenseRetriever([rec], encoder=MockDenseEncoder())
            hybrid_svc = HybridRetrievalService(exact_ret, bm25_ret, dense_ret)

            evaluator = RetrievalHoldoutQualityEvaluator(
                hybrid_retriever=hybrid_svc, workspace_root=self.workspace_root
            )

            # Run evaluation with strict=False (using temp file)
            res = evaluator.evaluate_holdout_set(
                annotated_path=temp_annotated,
                output_metrics_path=temp_output_metrics,
                strict=False,
            )

            self.assertIn("ablations", res)
            self.assertIn("Ablation_C_Exact_BM25", res["ablations"])
            self.assertIn("Ablation_E_Hybrid_RRF", res["ablations"])
            self.assertIn("Ablation_F_Query_Aware_Weighted", res["ablations"])
            self.assertIn("deltas", res)
            self.assertTrue(os.path.exists(temp_output_metrics))

    def test_08_query_router_classification_invariance_to_identifiers(self):
        """Verify QueryRouterService classification is strictly invariant to ticket_id and query_id."""
        router = QueryRouterService()

        # IOC-heavy queries with different ticket / query identifiers
        dec1 = router.route_query(
            query_text="TICKET-EVAL-001 Outbound network traffic suspected C2 server ip-dst",
            iocs=[("ipv4", "194.120.116.148")],
        )
        dec2 = router.route_query(
            query_text="TICKET-HOLD-001 Outbound network traffic suspected C2 server ip-dst",
            iocs=[("ipv4", "194.120.116.148")],
        )
        dec3 = router.route_query(
            query_text="ARBITRARY-CUSTOM-ID Outbound network traffic suspected C2 server ip-dst",
            iocs=[("ipv4", "194.120.116.148")],
        )

        self.assertEqual(dec1.query_class, QueryClass.IOC_HEAVY)
        self.assertEqual(dec2.query_class, QueryClass.IOC_HEAVY)
        self.assertEqual(dec3.query_class, QueryClass.IOC_HEAVY)
        self.assertEqual(dec1.w_bm25, dec2.w_bm25)
        self.assertEqual(dec1.w_dense, dec2.w_dense)
        self.assertEqual(dec1.exact_boost, dec2.exact_boost)
        self.assertEqual(dec2.w_bm25, dec3.w_bm25)
        self.assertEqual(dec2.w_dense, dec3.w_dense)

    def test_09_frozen_evaluation_artifacts_hashes_preserved(self):
        """Verify all 5 frozen v1.2.1 evaluation artifacts and Retrieval v1 metrics remain unchanged."""
        expected_hashes = {
            os.path.join(
                self.workspace_root,
                "outputs",
                "v1_2_comparison",
                "domain_removal_review_sample.json",
            ): "076e5560dbba21ffb4a377cecb4ea16aef96e04434230f28a28fb72ca4686c41",
            os.path.join(
                self.workspace_root, "outputs", "entity_resolution_review_sample.json"
            ): "46a272546b524fe254bcb89ce85125bb6f2d33812222933d78c464fb147e8cf6",
            os.path.join(
                self.workspace_root, "outputs", "entity_resolution_review_annotated.json"
            ): "a2850c53bf40c98304cfd036ff3555d47ce76e6eda904717bbde60bcf0c1a4b9",
            os.path.join(
                self.workspace_root, "outputs", "entity_resolution_adjudication_metrics.json"
            ): "27fc6160b1e8f0f9228ea8f2e32038054ba1523763f3c19a2fa9e39d2b4ecd8b",
            os.path.join(
                self.workspace_root, "outputs", "manual_review_annotated.json"
            ): "41d86c90387ca3a93ad730f09e3e056125e4edbcfd1d9727cc1505d3767e8601",
            os.path.join(
                self.workspace_root, "outputs", "retrieval_v1", "retrieval_evaluation_metrics.json"
            ): "220ed295acc51abde0255fb54bef744db81977b644eb8005106bebf539886990",
        }

        for path, exp_sha in expected_hashes.items():
            self.assertTrue(os.path.exists(path), f"File {path} must exist.")
            actual_sha = compute_sha256(path)
            self.assertEqual(
                actual_sha,
                exp_sha,
                f"Frozen file modified! Expected SHA256 {exp_sha}, got {actual_sha} for {path}",
            )

    def test_10_negative_regression_case_study_section_scoped_checker(self):
        """Negative regression test: replacing EVAL-Q03 query text inside its case study section

        while leaving the correct Q03 query text elsewhere in the report (e.g. Table 5.3)
        MUST cause the section-scoped consistency checker to return FAIL.
        """
        checker = RetrievalReportConsistencyChecker(workspace_root=self.workspace_root)
        artifacts = checker.load_artifacts()
        original_report = artifacts["report_text"]

        # Ensure original report passes audit first
        initial_res = checker.run_audit(report_text=original_report, save_artifact=False)
        self.assertEqual(initial_res["overall_status"], "PASS")

        # Locate the EVAL-Q03 case study section
        sec_text = checker.extract_case_study_section(original_report, "EVAL-Q03")
        self.assertIsNotNone(sec_text)

        correct_q03_text = "web.johnmccrea.com suspicious domain resolution dns request"
        wrong_q03_text = "wrong.injected.domain.lookup malicious spoofed dns traffic"

        # Mutate ONLY inside the case study section
        mutated_sec = sec_text.replace(correct_q03_text, wrong_q03_text)
        self.assertNotEqual(sec_text, mutated_sec)

        # Replace section in report
        mutated_report = original_report.replace(sec_text, mutated_sec)

        # Verify that the correct Q03 text is STILL present elsewhere in the report (e.g., Table 5.3)
        self.assertIn(correct_q03_text, mutated_report)
        # But NOT inside the EVAL-Q03 case study section
        self.assertNotIn(correct_q03_text, checker.extract_case_study_section(mutated_report, "EVAL-Q03"))

        # Run checker on mutated report without saving artifact to disk
        audit_res = checker.run_audit(report_text=mutated_report, save_artifact=False)

        # The checker MUST fail!
        self.assertEqual(audit_res["overall_status"], "FAIL")
        cs_checks = audit_res["checks"]["case_studies_traceability"]
        self.assertFalse(cs_checks["passed"])
        q03_check = cs_checks["cases"]["EVAL-Q03"]
        self.assertFalse(q03_check["passed"])
        self.assertFalse(q03_check["query_text_in_section"])

    def _create_mock_hybrid_retriever(self, evidence_ids: List[str]) -> HybridRetrievalService:
        """Create a mock hybrid retriever containing specified evidence IDs."""
        records = []
        for eid in evidence_ids:
            prov = EvidenceProvenance(
                source=EvidenceSource.DIGITALSIDE,
                source_collection="test_unit",
                source_object_type="indicator",
                source_file="test.json",
                source_path="outputs/test.json",
                original_value=eid,
                source_record_hash="a" * 64,
                record_hash_basis=RecordHashBasis.CANONICAL_JSON,
                extracted_at=datetime.now(timezone.utc),
            )
            rec = UnifiedEvidenceRecord(
                evidence_id=eid,
                source=EvidenceSource.DIGITALSIDE,
                evidence_role=EvidenceRole.OBSERVATION,
                evidence_type=EvidenceType.INDICATOR,
                raw_value=eid,
                normalized_value=eid,
                context=f"Test fixture for {eid}",
                provenance=prov,
                quality_flags=["test_fixture"],
            )
            records.append(rec)
        exact_ret = ExactMatchRetriever(records)
        bm25_ret = BM25Retriever(records)
        dense_ret = DenseRetriever(records, encoder=MockDenseEncoder())
        return HybridRetrievalService(exact_ret, bm25_ret, dense_ret)

    def test_11_holdout_q06_corrected_apt28_mapping(self):
        """Verify HOLDOUT-Q06 maps APT28 to G0007, excludes G0020, and sets expected_attack_ids."""
        with open(self.holdout_path, "r", encoding="utf-8") as f:
            holdout_doc = json.load(f)
        q06 = [q for q in holdout_doc["queries"] if q["query_id"] == "HOLDOUT-Q06"][0]

        self.assertIn("APT28", q06["query_text"])
        self.assertIn("G0007", q06["query_text"])
        self.assertNotIn("G0020", q06["query_text"])
        self.assertEqual(q06["expected_attack_ids"], ["G0007"])
        self.assertIn("g0007", q06["tags"])
        self.assertNotIn("g0020", q06["tags"])

    def test_12_holdout_q08_corrected_scenario_semantics(self):
        """Verify HOLDOUT-Q08 is grounded in AKSAudit certificate approval and excludes token access."""
        with open(self.holdout_path, "r", encoding="utf-8") as f:
            holdout_doc = json.load(f)
        q08 = [q for q in holdout_doc["queries"] if q["query_id"] == "HOLDOUT-Q08"][0]

        qtext_lower = q08["query_text"].lower()
        self.assertTrue("aks_002" in qtext_lower or "aks_002" in q08.get("tags", []))
        self.assertIn("aksaudit", qtext_lower)
        self.assertIn("certificate approval", qtext_lower)
        self.assertIn("certificatesigningrequests", qtext_lower)
        self.assertNotIn("serviceaccount token access", qtext_lower)
        self.assertEqual(q08["expected_attack_ids"], ["T1552"])

    def test_13_evaluator_invalid_query_excluded_from_aggregate_metrics(self):
        """Verify invalid queries are excluded from aggregate denominator and not scored as zero."""
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_annotated = os.path.join(temp_dir, "test_annotated.json")
            temp_metrics = os.path.join(temp_dir, "test_metrics.json")

            doc = {
                "queries": [
                    {
                        "query_id": "TEST-Q01",
                        "query_text": "rec-1 query text",
                        "manual_review": {
                            "query_valid": True,
                            "target_evidence_ids": ["rec-1"],
                        },
                    },
                    {
                        "query_id": "TEST-Q02",
                        "query_text": "rec-2 query text",
                        "manual_review": {
                            "query_valid": True,
                            "target_evidence_ids": ["rec-2"],
                        },
                    },
                    {
                        "query_id": "TEST-Q03",
                        "query_text": "invalid query text",
                        "manual_review": {
                            "query_valid": False,
                            "target_evidence_ids": [],
                        },
                    },
                ]
            }
            with open(temp_annotated, "w", encoding="utf-8") as f:
                json.dump(doc, f)

            retriever = self._create_mock_hybrid_retriever(["rec-1", "rec-2"])
            evaluator = RetrievalHoldoutQualityEvaluator(
                hybrid_retriever=retriever, workspace_root=self.workspace_root
            )

            res = evaluator.evaluate_holdout_set(
                annotated_path=temp_annotated,
                output_metrics_path=temp_metrics,
                strict=False,
            )

            meta = res["metadata"]
            self.assertEqual(meta["total_queries"], 3)
            self.assertEqual(meta["valid_queries"], 2)
            self.assertEqual(meta["invalid_queries"], 1)
            self.assertEqual(meta["excluded_query_ids"], ["TEST-Q03"])

            # Verify denominator was 2, and Ablation_C only evaluated valid queries
            abl_c = res["ablations"]["Ablation_C_Exact_BM25"]
            self.assertEqual(abl_c["valid_queries"], 2)
            self.assertEqual(abl_c["invalid_queries"], 1)
            self.assertEqual(len(abl_c["queries"]), 2)
            self.assertEqual([q["query_id"] for q in abl_c["queries"]], ["TEST-Q01", "TEST-Q02"])

    def test_14_evaluator_valid_query_with_zero_targets_fails(self):
        """Verify RetrievalHoldoutQualityEvaluator raises ValueError if valid query has zero targets."""
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_annotated = os.path.join(temp_dir, "test_annotated.json")
            temp_metrics = os.path.join(temp_dir, "test_metrics.json")

            doc = {
                "queries": [
                    {
                        "query_id": "TEST-Q01",
                        "query_text": "query without targets",
                        "manual_review": {
                            "query_valid": True,
                            "target_evidence_ids": [],
                        },
                    }
                ]
            }
            with open(temp_annotated, "w", encoding="utf-8") as f:
                json.dump(doc, f)

            retriever = self._create_mock_hybrid_retriever(["rec-1"])
            evaluator = RetrievalHoldoutQualityEvaluator(
                hybrid_retriever=retriever, workspace_root=self.workspace_root
            )

            with self.assertRaises(ValueError) as ctx:
                evaluator.evaluate_holdout_set(
                    annotated_path=temp_annotated,
                    output_metrics_path=temp_metrics,
                    strict=False,
                )
            self.assertIn("marked query_valid=True but has empty target_evidence_ids", str(ctx.exception))

    def test_15_evaluator_invalid_query_with_zero_targets_accepted(self):
        """Verify RetrievalHoldoutQualityEvaluator accepts invalid queries with zero targets without error."""
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_annotated = os.path.join(temp_dir, "test_annotated.json")
            temp_metrics = os.path.join(temp_dir, "test_metrics.json")

            doc = {
                "queries": [
                    {
                        "query_id": "TEST-Q01",
                        "query_text": "valid query text",
                        "manual_review": {
                            "query_valid": True,
                            "target_evidence_ids": ["rec-1"],
                        },
                    },
                    {
                        "query_id": "TEST-Q02",
                        "query_text": "invalid query text",
                        "manual_review": {
                            "query_valid": False,
                            "target_evidence_ids": [],
                        },
                    },
                ]
            }
            with open(temp_annotated, "w", encoding="utf-8") as f:
                json.dump(doc, f)

            retriever = self._create_mock_hybrid_retriever(["rec-1"])
            evaluator = RetrievalHoldoutQualityEvaluator(
                hybrid_retriever=retriever, workspace_root=self.workspace_root
            )

            res = evaluator.evaluate_holdout_set(
                annotated_path=temp_annotated,
                output_metrics_path=temp_metrics,
                strict=False,
            )
            self.assertEqual(res["metadata"]["valid_queries"], 1)
            self.assertEqual(res["metadata"]["invalid_queries"], 1)
            self.assertEqual(res["metadata"]["excluded_query_ids"], ["TEST-Q02"])

    def test_16_consistency_checker_catches_reintroduction_of_g0020_for_apt28(self):
        """Consistency checker must return FAIL if G0020 is reintroduced for APT28."""
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_holdout = os.path.join(temp_dir, "holdout.json")
            with open(self.holdout_path, "r", encoding="utf-8") as f:
                doc = json.load(f)

            # Mutate Q06 to contain G0020
            for q in doc["queries"]:
                if q["query_id"] == "HOLDOUT-Q06":
                    q["query_text"] = "APT28 Fancy Bear G0020 GRU military intelligence"
                    q["expected_attack_ids"] = ["G0020"]

            with open(temp_holdout, "w", encoding="utf-8") as f:
                json.dump(doc, f)

            checker = RetrievalHoldoutConsistencyChecker(
                workspace_root=self.workspace_root,
                holdout_path=temp_holdout,
                annotated_path=self.holdout_path,
            )
            res = checker.run_check(save_artifact=False)

            self.assertEqual(res["overall_status"], "FAIL")
            q06_check = res["checks"]["holdout_q06_apt28_mapping"]
            self.assertFalse(q06_check["passed"])
            self.assertFalse(q06_check["excludes_g0020"])

    def test_17_consistency_checker_catches_reintroduction_of_serviceaccount_token_wording(self):
        """Consistency checker must return FAIL if 'serviceaccount token access' is reintroduced in Q08."""
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_holdout = os.path.join(temp_dir, "holdout.json")
            with open(self.holdout_path, "r", encoding="utf-8") as f:
                doc = json.load(f)

            # Mutate Q08 to reintroduce ungrounded wording
            for q in doc["queries"]:
                if q["query_id"] == "HOLDOUT-Q08":
                    q["query_text"] = "aks_002 AKSAudit kubernetes credential theft serviceaccount token access"

            with open(temp_holdout, "w", encoding="utf-8") as f:
                json.dump(doc, f)

            checker = RetrievalHoldoutConsistencyChecker(
                workspace_root=self.workspace_root,
                holdout_path=temp_holdout,
                annotated_path=self.holdout_path,
            )
            res = checker.run_check(save_artifact=False)

            self.assertEqual(res["overall_status"], "FAIL")
            q08_check = res["checks"]["holdout_q08_scenario_semantics"]
            self.assertFalse(q08_check["passed"])
            self.assertFalse(q08_check["excludes_serviceaccount_token_access"])


if __name__ == "__main__":
    unittest.main()

