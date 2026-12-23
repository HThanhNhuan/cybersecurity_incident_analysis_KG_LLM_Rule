"""Targeted unit tests for Domain Removal Audit between ER v1.1 and Entity/Evidence Quality v1.2.1.

Verifies:
1. Exact domain counting: 459 in v1.1, 85 in v1.2.1, 374 removed.
2. Complete and mutually exclusive classification across 7 primary removal reasons:
   - 15 kubernetes_api_group
   - 63 iso_timestamp
   - 118 filename_or_file_artifact
   - 178 unsupported_indicator_type
   - 0 invalid_hostname_structure
   - 0 property_or_schema_token
   - 0 other
3. Conservative detector flags 0 suspicious valid domains lost.
4. Stratified review sample consists of exactly 30 diverse items (seed 502) with unlabeled manual fields.
5. Audit report adheres to strict wording requirements (no '374 false positives eliminated').
6. Frozen evaluation artifacts remain strictly bit-for-bit unchanged.
"""

from __future__ import annotations

import hashlib
import json
import os
import unittest
from typing import Any, Dict, List

from backend.analysis.audit_domain_removals import run_domain_removal_audit


class TestDomainRemovalAudit(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.workspace_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
        cls.output_dir = os.path.join(cls.workspace_root, "outputs", "v1_2_comparison")
        cls.audit_res = run_domain_removal_audit(workspace_root=cls.workspace_root)

    def test_exact_domain_counts(self) -> None:
        self.assertEqual(self.audit_res["v1_1_domains"], 459)
        self.assertEqual(self.audit_res["v1_2_1_domains"], 85)
        self.assertEqual(self.audit_res["total_removed"], 374)

    def test_classification_distribution(self) -> None:
        counts = self.audit_res["count_by_reason"]
        self.assertEqual(counts["kubernetes_api_group"], 15)
        self.assertEqual(counts["iso_timestamp"], 63)
        self.assertEqual(counts["filename_or_file_artifact"], 118)
        self.assertEqual(counts["unsupported_indicator_type"], 178)
        self.assertEqual(counts["invalid_hostname_structure"], 0)
        self.assertEqual(counts["property_or_schema_token"], 0)
        self.assertEqual(counts["other"], 0)

        total_sum = sum(counts.values())
        self.assertEqual(total_sum, 374)

    def test_possible_valid_domains_detector(self) -> None:
        self.assertEqual(self.audit_res["possible_valid_domains_count"], 0)
        pv_file = os.path.join(self.output_dir, "domain_removal_possible_valid.json")
        self.assertTrue(os.path.exists(pv_file))
        with open(pv_file, "r", encoding="utf-8") as f:
            data = json.load(f)
        self.assertEqual(data["total_checked"], 374)
        self.assertEqual(data["possible_valid_domains_count"], 0)
        self.assertEqual(len(data["records"]), 0)

    def test_review_sample_format_and_stratification(self) -> None:
        sample_file = os.path.join(self.output_dir, "domain_removal_review_sample.json")
        self.assertTrue(os.path.exists(sample_file))
        with open(sample_file, "r", encoding="utf-8") as f:
            data = json.load(f)

        samples = data.get("samples", [])
        self.assertEqual(len(samples), 30)

        # Check sample IDs and unlabeled manual fields
        for idx, s in enumerate(samples, start=1):
            expected_id = f"rem-sample-{idx:02d}"
            self.assertEqual(s["sample_id"], expected_id)
            self.assertIn("canonical_value", s)
            self.assertIn("removal_reason", s)
            self.assertIn("source", s)
            self.assertIn("raw_values", s)
            self.assertIn("manual_review", s)

            mr = s["manual_review"]
            self.assertIsNone(mr["removal_correct"])
            self.assertIsNone(mr["actually_valid_domain"])
            self.assertIsNone(mr["notes"])

        # Check stratification across all 4 active categories
        reasons_in_sample = {s["removal_reason"] for s in samples}
        self.assertEqual(
            reasons_in_sample,
            {"kubernetes_api_group", "iso_timestamp", "filename_or_file_artifact", "unsupported_indicator_type"},
        )

    def test_audit_report_content_and_wording(self) -> None:
        report_file = os.path.join(self.output_dir, "domain_removal_audit_report.md")
        self.assertTrue(os.path.exists(report_file))
        with open(report_file, "r", encoding="utf-8") as f:
            text = f.read()

        # Mandatory wording: "374 domain canonical entities were excluded after stricter typing/filtering"
        self.assertIn("374 domain canonical entities were excluded after stricter typing/filtering", text)

        # Forbidden wording: "374 false positives eliminated"
        self.assertNotIn("374 false positives eliminated", text)

        # Must mention 5 fixed failure cases
        self.assertIn("det-sample-04", text)
        self.assertIn("det-sample-15", text)
        self.assertIn("strong-sample-07", text)
        self.assertIn("strong-sample-11", text)
        self.assertIn("strong-sample-13", text)

        # Must explicitly state corpus-wide correctness caveat
        self.assertIn("corpus-wide correctness", text)

    def test_comparison_report_version_labels(self) -> None:
        comp_file = os.path.join(self.output_dir, "v1_1_vs_v1_2_comparison_report.md")
        self.assertTrue(os.path.exists(comp_file))
        with open(comp_file, "r", encoding="utf-8") as f:
            text = f.read()

        self.assertIn("Entity/Evidence Quality v1.2.1", text)
        self.assertNotIn("ER v1.2 Hardened", text)

    def test_frozen_artifacts_integrity(self) -> None:
        frozen_hashes = {
            "entity_resolution_review_sample.json": "46a272546b524fe254bcb89ce85125bb6f2d33812222933d78c464fb147e8cf6",
            "entity_resolution_review_annotated.json": "a2850c53bf40c98304cfd036ff3555d47ce76e6eda904717bbde60bcf0c1a4b9",
            "entity_resolution_adjudication_metrics.json": "27fc6160b1e8f0f9228ea8f2e32038054ba1523763f3c19a2fa9e39d2b4ecd8b",
            "manual_review_annotated.json": "41d86c90387ca3a93ad730f09e3e056125e4edbcfd1d9727cc1505d3767e8601",
        }
        for filename, expected_hash in frozen_hashes.items():
            path = os.path.join(self.workspace_root, "outputs", filename)
            self.assertTrue(os.path.exists(path), f"Missing frozen file: {filename}")
            with open(path, "rb") as f:
                actual_hash = hashlib.sha256(f.read()).hexdigest()
            self.assertEqual(
                actual_hash,
                expected_hash,
                f"INTEGRITY VIOLATION: {filename} SHA-256 changed from {expected_hash} to {actual_hash}",
            )


if __name__ == "__main__":
    unittest.main()
