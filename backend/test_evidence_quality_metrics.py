"""Test Baseline Evidence Quality Metrics Computation.

Verifies:
1. Exact calculation of baseline metrics on outputs/manual_review_annotated.json.
2. Review coverage (45 total, 15 per source).
3. Exact numerator / denominator for all metrics.
4. Correct exclusion of nulls.
5. Sample-based semantic evidence precision formula.
6. Absolute immutability of outputs/manual_review_annotated.json.
"""

import hashlib
import json
import os
import unittest

from backend.analysis.evidence_quality_evaluator import EvidenceQualityEvaluator


class TestEvidenceQualityMetrics(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.workspace_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
        cls.annotated_path = os.path.join(cls.workspace_root, "outputs", "manual_review_annotated.json")
        with open(cls.annotated_path, "rb") as f:
            cls.expected_hash = hashlib.sha256(f.read()).hexdigest()

        with open(cls.annotated_path, "r", encoding="utf-8") as f:
            cls.data = json.load(f)

        cls.evaluator = EvidenceQualityEvaluator()
        cls.result = cls.evaluator.evaluate_annotations(cls.data["samples"])

    def test_manual_annotation_file_integrity(self):
        with open(self.annotated_path, "rb") as f:
            current_hash = hashlib.sha256(f.read()).hexdigest()
        self.assertEqual(current_hash, self.expected_hash, "manual_review_annotated.json must not be modified!")

    def test_review_coverage(self):
        cov = self.result["review_coverage"]
        self.assertEqual(cov["total_samples"], 45)
        self.assertEqual(cov["reviewed_samples_by_source"]["cti_realm"], 15)
        self.assertEqual(cov["reviewed_samples_by_source"]["mitre_attack"], 15)
        self.assertEqual(cov["reviewed_samples_by_source"]["digitalside"], 15)
        self.assertEqual(cov["unreviewed_or_null_label_counts"]["provenance_correct"], 15)
        self.assertEqual(cov["unreviewed_or_null_label_counts"]["correct_entity_reference"], 5)
        self.assertEqual(cov["unreviewed_or_null_label_counts"]["false_positive_category"], 25)

    def test_overall_metrics_numerators_and_denominators(self):
        ov = self.result["overall_metrics"]
        self.assertEqual(ov["extraction_accuracy"]["numerator"], 45)
        self.assertEqual(ov["extraction_accuracy"]["denominator"], 45)
        self.assertEqual(ov["extraction_accuracy"]["value"], 1.0)

        self.assertEqual(ov["type_accuracy"]["numerator"], 25)
        self.assertEqual(ov["type_accuracy"]["denominator"], 45)
        self.assertEqual(ov["type_accuracy"]["value"], 0.5556)

        self.assertEqual(ov["normalization_accuracy"]["numerator"], 45)
        self.assertEqual(ov["normalization_accuracy"]["denominator"], 45)
        self.assertEqual(ov["normalization_accuracy"]["value"], 1.0)

        self.assertEqual(ov["entity_reference_accuracy"]["numerator"], 24)
        self.assertEqual(ov["entity_reference_accuracy"]["denominator"], 40)
        self.assertEqual(ov["entity_reference_accuracy"]["value"], 0.6)

        self.assertEqual(ov["provenance_accuracy"]["numerator"], 30)
        self.assertEqual(ov["provenance_accuracy"]["denominator"], 30)
        self.assertEqual(ov["provenance_accuracy"]["value"], 1.0)

        sp = ov["sample_based_semantic_evidence_precision"]
        self.assertEqual(sp["numerator"], 25)
        self.assertEqual(sp["denominator"], 45)
        self.assertEqual(sp["value"], 0.5556)

        self.assertEqual(ov["recall"], "not_available")
        self.assertEqual(ov["f1"], "not_available")

    def test_source_metrics(self):
        sm = self.result["source_metrics"]

        # CTI_REALM
        cti = sm["cti_realm"]
        self.assertEqual(cti["extraction_accuracy"]["value"], 1.0)
        self.assertEqual(cti["type_accuracy"]["value"], 0.0)
        self.assertEqual(cti["normalization_accuracy"]["value"], 1.0)
        self.assertEqual(cti["entity_reference_accuracy"]["value"], 0.0)
        self.assertEqual(cti["provenance_accuracy"]["value"], "not_applicable")
        self.assertEqual(cti["sample_based_semantic_evidence_precision"]["value"], 0.0)

        # MITRE_ATTACK
        mitre = sm["mitre_attack"]
        self.assertEqual(mitre["extraction_accuracy"]["value"], 1.0)
        self.assertEqual(mitre["type_accuracy"]["value"], 1.0)
        self.assertEqual(mitre["normalization_accuracy"]["value"], 1.0)
        self.assertEqual(mitre["entity_reference_accuracy"]["value"], 1.0)
        self.assertEqual(mitre["provenance_accuracy"]["value"], 1.0)
        self.assertEqual(mitre["sample_based_semantic_evidence_precision"]["value"], 1.0)

        # DIGITALSIDE
        ds = sm["digitalside"]
        self.assertEqual(ds["extraction_accuracy"]["value"], 1.0)
        self.assertEqual(ds["type_accuracy"]["value"], 0.6667)
        self.assertEqual(ds["normalization_accuracy"]["value"], 1.0)
        self.assertEqual(ds["entity_reference_accuracy"]["value"], 0.9)
        self.assertEqual(ds["provenance_accuracy"]["value"], 1.0)
        self.assertEqual(ds["sample_based_semantic_evidence_precision"]["value"], 0.6667)

    def test_error_breakdown(self):
        eb = self.result["error_breakdown"]
        self.assertEqual(eb["errors_by_source"]["cti_realm"], 15)
        self.assertEqual(eb["errors_by_source"]["digitalside"], 5)
        self.assertEqual(eb["errors_by_evidence_type"]["indicator"], 20)
        self.assertEqual(eb["main_semantic_error_categories"]["total_semantic_classification_errors"], 20)


if __name__ == "__main__":
    unittest.main()
