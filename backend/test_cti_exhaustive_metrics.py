"""Test CTI Exhaustive Human Annotation & Recall/F1 Evaluation.

Verifies:
1. Hash integrity of outputs/manual_review_annotated.json (must remain strictly unchanged).
2. Span integrity for 100% of human ground-truth items and extractor evidence items against raw_text.
3. Occurrence-level micro metrics (324 TP, 142 FP, 34 FN, Precision=69.53%, Recall=90.50%, F1=78.64%).
4. Unique-value-level micro metrics (135 TP, 52 FP, 22 FN).
5. Handling of zero-evidence / edge-case reports:
   - Report 31: 0 extracted, 13 ground truth, Recall=0.0%.
   - Report 19: 0 extracted, 0 ground truth, Precision/Recall/F1 = not_applicable.
6. High-level group metrics and strict 12-type ontology consistency.
7. Verification that outputs/cti_exhaustive_annotation.json, outputs/cti_extraction_recall_metrics.json,
   and outputs/cti_extraction_recall_metrics.txt are properly written and valid JSON/text.
"""

import hashlib
import json
import os
import unittest

from backend.analysis.cti_exhaustive_evaluator import CTIExhaustiveEvaluator


class TestCTIExhaustiveMetrics(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.workspace_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
        cls.outputs_dir = os.path.join(cls.workspace_root, "outputs")
        cls.annotated_path = os.path.join(cls.outputs_dir, "manual_review_annotated.json")

        with open(cls.annotated_path, "rb") as f:
            cls.expected_baseline_hash = hashlib.sha256(f.read()).hexdigest()

        cls.evaluator = CTIExhaustiveEvaluator(workspace_root=cls.workspace_root)
        cls.eval_result = cls.evaluator.build_ground_truth_and_evaluate()

    def test_baseline_manual_review_hash_integrity(self):
        """manual_review_annotated.json must not be modified in this milestone."""
        with open(self.annotated_path, "rb") as f:
            current_hash = hashlib.sha256(f.read()).hexdigest()
        self.assertEqual(
            current_hash,
            self.expected_baseline_hash,
            "outputs/manual_review_annotated.json SHA-256 hash has changed!",
        )

    def test_ground_truth_and_evidence_span_integrity(self):
        """Every single ground-truth item and extracted evidence item must match raw_text exactly."""
        with open(self.evaluator.subset_path, "r", encoding="utf-8") as f:
            raw_reports = {r["report_id"]: r["raw_content"] for r in json.load(f)["reports"]}

        for r in self.eval_result["reports"]:
            rid = r["report_id"]
            raw_text = raw_reports[rid]

            # Verify ground truth spans
            for gt in r["human_ground_truth"]:
                span_text = raw_text[gt["span_start"]:gt["span_end"]]
                self.assertEqual(
                    span_text,
                    gt["text"],
                    f"Ground truth span mismatch in report {rid} for id {gt['id']}",
                )

            # Verify extractor evidence spans
            for ev in r["extractor_evidence"]:
                span_text = raw_text[ev["span_start"]:ev["span_end"]]
                self.assertEqual(
                    span_text,
                    ev["raw_value"],
                    f"Evidence span mismatch in report {rid} for id {ev['evidence_id']}",
                )

    def test_corpus_level_micro_metrics(self):
        """Micro metrics must match verified totals: 324 TP, 142 FP, 34 FN across 466 extractions."""
        micro_occ = self.eval_result["aggregate_metrics"]["micro_metrics"]["occurrence_level"]
        self.assertEqual(micro_occ["total_extracted"], 466)
        self.assertEqual(micro_occ["total_ground_truth"], 358)
        self.assertEqual(micro_occ["tp"], 324)
        self.assertEqual(micro_occ["fp"], 142)
        self.assertEqual(micro_occ["fn"], 34)
        self.assertAlmostEqual(micro_occ["precision"], 0.6953, places=4)
        self.assertAlmostEqual(micro_occ["recall"], 0.9050, places=4)
        self.assertAlmostEqual(micro_occ["f1"], 0.7864, places=4)

    def test_corpus_level_unique_metrics(self):
        """Unique metrics: 135 unique TP, 52 unique FP, 22 unique FN."""
        micro_u = self.eval_result["aggregate_metrics"]["micro_metrics"]["unique_level"]
        self.assertEqual(micro_u["tp_unique"], 135)
        self.assertEqual(micro_u["fp_unique"], 52)
        self.assertEqual(micro_u["fn_unique"], 22)
        self.assertAlmostEqual(micro_u["precision"], 0.7219, places=4)
        self.assertAlmostEqual(micro_u["recall"], 0.8599, places=4)
        self.assertAlmostEqual(micro_u["f1"], 0.7849, places=4)

    def test_edge_cases_reports_31_and_19(self):
        """Verify handling of low/zero evidence reports."""
        summaries = self.eval_result["report_summaries"]

        # Report 31 (prose MITRE descriptions, 0 explicit IDs extracted, 13 ground-truth items)
        r31_occ = summaries["31"]["occurrence_metrics"]
        self.assertEqual(r31_occ["extracted_count"], 0)
        self.assertEqual(r31_occ["ground_truth_count"], 13)
        self.assertEqual(r31_occ["tp"], 0)
        self.assertEqual(r31_occ["fp"], 0)
        self.assertEqual(r31_occ["fn"], 13)
        self.assertEqual(r31_occ["precision"], "not_applicable")
        self.assertEqual(r31_occ["recall"], 0.0)

        # Report 19 (scraped navigation page, 0 extracted, 0 ground truth)
        r19_occ = summaries["19"]["occurrence_metrics"]
        self.assertEqual(r19_occ["extracted_count"], 0)
        self.assertEqual(r19_occ["ground_truth_count"], 0)
        self.assertEqual(r19_occ["tp"], 0)
        self.assertEqual(r19_occ["fp"], 0)
        self.assertEqual(r19_occ["fn"], 0)
        self.assertEqual(r19_occ["precision"], "not_applicable")
        self.assertEqual(r19_occ["recall"], "not_applicable")
        self.assertEqual(r19_occ["f1"], "not_applicable")

    def test_high_level_group_metrics(self):
        """Verify performance across IOCs, Threat Entities, and ATT&CK groups."""
        groups = self.eval_result["aggregate_metrics"]["by_high_level_group"]

        # IOCs: low precision (benign URLs/IPs), high recall
        ioc = groups["ioc_types"]
        self.assertEqual(ioc["tp"], 11)
        self.assertEqual(ioc["fp"], 138)
        self.assertEqual(ioc["fn"], 0)
        self.assertAlmostEqual(ioc["recall"], 1.0, places=4)

        # Threat Entities: high precision (catalog-based)
        ent = groups["threat_entity_types"]
        self.assertEqual(ent["tp"], 148)
        self.assertEqual(ent["fp"], 4)
        self.assertEqual(ent["fn"], 21)
        self.assertAlmostEqual(ent["precision"], 0.9737, places=4)

        # ATT&CK: 100% precision on explicit codes
        att = groups["mitre_attack_types"]
        self.assertEqual(att["tp"], 165)
        self.assertEqual(att["fp"], 0)
        self.assertEqual(att["fn"], 13)
        self.assertAlmostEqual(att["precision"], 1.0, places=4)

    def test_artifact_files_exist_and_valid(self):
        """Verify that all generated artifact files exist and are valid."""
        ann_path = os.path.join(self.outputs_dir, "cti_exhaustive_annotation.json")
        rec_json = os.path.join(self.outputs_dir, "cti_extraction_recall_metrics.json")
        rec_txt = os.path.join(self.outputs_dir, "cti_extraction_recall_metrics.txt")

        self.assertTrue(os.path.exists(ann_path))
        self.assertTrue(os.path.exists(rec_json))
        self.assertTrue(os.path.exists(rec_txt))

        with open(ann_path, "r", encoding="utf-8") as f:
            ann_data = json.load(f)
            self.assertEqual(len(ann_data["reports"]), 9)

        with open(rec_json, "r", encoding="utf-8") as f:
            rec_data = json.load(f)
            self.assertEqual(rec_data["aggregate_metrics"]["micro_metrics"]["occurrence_level"]["tp"], 324)

        with open(rec_txt, "r", encoding="utf-8") as f:
            txt_content = f.read()
            self.assertIn("CTI EVIDENCE EXTRACTION RECALL & F1 EVALUATION REPORT", txt_content)
            self.assertIn("Micro Precision:             324/466 = 69.53%", txt_content)


if __name__ == "__main__":
    unittest.main()
