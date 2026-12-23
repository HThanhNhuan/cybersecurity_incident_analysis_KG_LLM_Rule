"""Tests for Domain Removal Manual Adjudication CLI, Status, and Evaluator.

Covers:
1. Save and resume functionality (preserves reviews, leaves unreviewed intact).
2. Skip navigation (skipping does not record or alter decision).
3. Jump navigation (by sample_id and 1-based index; invalid handled safely).
4. Edit workflow (editing a sample overwrites only that sample).
5. Atomic save mechanism (writes via .tmp and atomic replace).
6. Evaluator strictly refuses incomplete reviews.
7. Evaluator accurately computes all precision and error metrics on complete review.
8. Status tracking utility accurately reports counts by category.
9. Frozen files SHA-256 integrity check.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import tempfile
import unittest
from unittest.mock import patch

from backend.analysis.domain_removal_manual_review import (
    compute_sha256,
    load_or_init_annotated_file,
    prompt_jump,
    save_annotated_file,
)
from backend.analysis.domain_removal_quality_evaluator import (
    DISCLAIMER_TEXT,
    evaluate_domain_removal_adjudication,
)
from backend.analysis.domain_removal_review_status import get_review_status


class TestDomainRemovalManualReview(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.workspace_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
        cls.sample_path = os.path.join(
            cls.workspace_root, "outputs", "v1_2_comparison", "domain_removal_review_sample.json"
        )
        cls.assertTrue(os.path.exists(cls.sample_path), "Sample file must exist.")

        with open(cls.sample_path, "r", encoding="utf-8") as f:
            cls.sample_data = json.load(f)
        cls.samples = cls.sample_data["samples"]
        cls.sample_id_to_idx = {s["sample_id"]: i for i, s in enumerate(cls.samples)}

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.temp_annotated_path = os.path.join(self.temp_dir.name, "domain_removal_review_annotated.json")
        self.temp_metrics_path = os.path.join(self.temp_dir.name, "domain_removal_adjudication_metrics.json")

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def test_init_fresh_annotated_file(self) -> None:
        """Fresh initialization should preserve all 30 samples with None decisions."""
        doc, sha = load_or_init_annotated_file(self.sample_path, self.temp_annotated_path, self.workspace_root)
        self.assertEqual(len(doc["samples"]), 30)
        self.assertEqual(doc["metadata"]["reviewed_count"], 0)
        self.assertEqual(doc["metadata"]["total_samples"], 30)

        for s in doc["samples"]:
            mr = s["manual_review"]
            self.assertIsNone(mr["removal_correct"])
            self.assertIsNone(mr["actually_valid_domain"])
            self.assertIsNone(mr["notes"])

    def test_save_and_resume(self) -> None:
        """Saving reviews and reloading must resume with decisions preserved."""
        doc, _ = load_or_init_annotated_file(self.sample_path, self.temp_annotated_path, self.workspace_root)

        # Record decision for sample 0 and sample 1
        doc["samples"][0]["manual_review"] = {
            "removal_correct": True,
            "actually_valid_domain": False,
            "notes": "Kubernetes API group correctly excluded",
        }
        doc["samples"][1]["manual_review"] = {
            "removal_correct": True,
            "actually_valid_domain": False,
            "notes": "Verified RBAC namespace",
        }

        save_annotated_file(self.temp_annotated_path, doc)

        # Reload
        reloaded_doc, _ = load_or_init_annotated_file(self.sample_path, self.temp_annotated_path, self.workspace_root)
        self.assertEqual(reloaded_doc["metadata"]["reviewed_count"], 2)
        self.assertEqual(reloaded_doc["samples"][0]["manual_review"]["removal_correct"], True)
        self.assertEqual(reloaded_doc["samples"][1]["manual_review"]["removal_correct"], True)
        self.assertIsNone(reloaded_doc["samples"][2]["manual_review"]["removal_correct"])

    def test_skip_navigation_preserves_unreviewed(self) -> None:
        """Skipping a sample leaves its manual_review unreviewed."""
        doc, _ = load_or_init_annotated_file(self.sample_path, self.temp_annotated_path, self.workspace_root)

        # Record decision for sample 0, leave sample 1 unreviewed (simulating skip)
        doc["samples"][0]["manual_review"] = {
            "removal_correct": True,
            "actually_valid_domain": False,
            "notes": None,
        }
        save_annotated_file(self.temp_annotated_path, doc)

        with open(self.temp_annotated_path, "r", encoding="utf-8") as f:
            data = json.load(f)
        self.assertIsNotNone(data["samples"][0]["manual_review"]["removal_correct"])
        self.assertIsNone(data["samples"][1]["manual_review"]["removal_correct"])

    def test_jump_navigation(self) -> None:
        """Jump navigation supports exact ID, case-insensitive ID, and 1-based number."""
        # Empty input -> None (cancelled)
        with patch("builtins.input", return_value=""):
            self.assertIsNone(prompt_jump(self.sample_id_to_idx, 30))

        # Exact ID
        with patch("builtins.input", return_value="rem-sample-04"):
            self.assertEqual(prompt_jump(self.sample_id_to_idx, 30), 3)

        # Case-insensitive ID
        with patch("builtins.input", return_value="REM-SAMPLE-15"):
            self.assertEqual(prompt_jump(self.sample_id_to_idx, 30), 14)

        # 1-based index (e.g. "4" -> index 3)
        with patch("builtins.input", return_value="4"):
            self.assertEqual(prompt_jump(self.sample_id_to_idx, 30), 3)

        with patch("builtins.input", return_value="30"):
            self.assertEqual(prompt_jump(self.sample_id_to_idx, 30), 29)

        # Invalid ID / out of bounds
        with patch("builtins.input", return_value="invalid-id-999"):
            self.assertIsNone(prompt_jump(self.sample_id_to_idx, 30))

        with patch("builtins.input", return_value="99"):
            self.assertIsNone(prompt_jump(self.sample_id_to_idx, 30))

    def test_edit_overwrites_only_target_sample(self) -> None:
        """Editing an already reviewed sample modifies only that sample."""
        doc, _ = load_or_init_annotated_file(self.sample_path, self.temp_annotated_path, self.workspace_root)

        doc["samples"][0]["manual_review"] = {
            "removal_correct": False,
            "actually_valid_domain": True,
            "notes": "Initial wrong label",
        }
        doc["samples"][1]["manual_review"] = {
            "removal_correct": True,
            "actually_valid_domain": False,
            "notes": "Other sample",
        }
        save_annotated_file(self.temp_annotated_path, doc)

        # Edit sample 0
        doc["samples"][0]["manual_review"] = {
            "removal_correct": True,
            "actually_valid_domain": False,
            "notes": "Corrected decision after inspection",
        }
        save_annotated_file(self.temp_annotated_path, doc)

        reloaded_doc, _ = load_or_init_annotated_file(self.sample_path, self.temp_annotated_path, self.workspace_root)
        self.assertEqual(reloaded_doc["samples"][0]["manual_review"]["removal_correct"], True)
        self.assertEqual(reloaded_doc["samples"][0]["manual_review"]["notes"], "Corrected decision after inspection")
        self.assertEqual(reloaded_doc["samples"][1]["manual_review"]["notes"], "Other sample")

    def test_atomic_save(self) -> None:
        """Atomic save must leave no leftover .tmp file on normal write."""
        doc, _ = load_or_init_annotated_file(self.sample_path, self.temp_annotated_path, self.workspace_root)
        save_annotated_file(self.temp_annotated_path, doc)

        self.assertTrue(os.path.exists(self.temp_annotated_path))
        self.assertFalse(os.path.exists(f"{self.temp_annotated_path}.tmp"))

    def test_evaluator_refuses_incomplete_review(self) -> None:
        """Evaluator must raise ValueError when fewer than 30 samples are reviewed."""
        doc, _ = load_or_init_annotated_file(self.sample_path, self.temp_annotated_path, self.workspace_root)

        # 0 reviewed
        save_annotated_file(self.temp_annotated_path, doc)
        with self.assertRaises(ValueError) as ctx:
            evaluate_domain_removal_adjudication(
                annotated_path=self.temp_annotated_path,
                output_metrics_path=self.temp_metrics_path,
            )
        self.assertIn("review incomplete", str(ctx.exception))

        # Partial review (10/30)
        for i in range(10):
            doc["samples"][i]["manual_review"] = {
                "removal_correct": True,
                "actually_valid_domain": False,
                "notes": None,
            }
        save_annotated_file(self.temp_annotated_path, doc)

        with self.assertRaises(ValueError) as ctx2:
            evaluate_domain_removal_adjudication(
                annotated_path=self.temp_annotated_path,
                output_metrics_path=self.temp_metrics_path,
            )
        self.assertIn("10/30", str(ctx2.exception))

    def test_evaluator_calculates_correct_metrics(self) -> None:
        """Evaluator computes accurate precision, rates, and breakdown on complete review."""
        doc, _ = load_or_init_annotated_file(self.sample_path, self.temp_annotated_path, self.workspace_root)

        # Synthesize a complete review: 28 correct, 2 incorrect (errors)
        for i, s in enumerate(doc["samples"]):
            is_error = i in (13, 22)  # sample 14 and 23 as errors
            s["manual_review"] = {
                "removal_correct": not is_error,
                "actually_valid_domain": is_error,
                "notes": "synthetic test annotation",
            }
        save_annotated_file(self.temp_annotated_path, doc)

        res = evaluate_domain_removal_adjudication(
            annotated_path=self.temp_annotated_path,
            output_metrics_path=self.temp_metrics_path,
        )

        self.assertEqual(res["reviewed_count"], 30)
        self.assertEqual(res["removal_correct_true"], 28)
        self.assertEqual(res["removal_correct_false"], 2)
        self.assertAlmostEqual(res["overall_removal_precision"], 28 / 30, places=4)
        self.assertEqual(res["actually_valid_domain_count"], 2)
        self.assertAlmostEqual(res["actually_valid_domain_rate"], 2 / 30, places=4)

        # Check disclaimer
        self.assertEqual(res["disclaimer"], DISCLAIMER_TEXT)

        # Check breakdown
        self.assertIn("filename_or_file_artifact", res["by_removal_reason"])
        self.assertIn("unsupported_indicator_type", res["by_removal_reason"])
        self.assertIn("iso_timestamp", res["by_removal_reason"])
        self.assertIn("kubernetes_api_group", res["by_removal_reason"])

        # Check file was written to disk
        self.assertTrue(os.path.exists(self.temp_metrics_path))

    def test_status_utility(self) -> None:
        """Status utility correctly reports counts by reason."""
        status = get_review_status(self.workspace_root)
        self.assertEqual(status["total_samples"], 30)
        self.assertEqual(status["reviewed_count"], 0)
        self.assertEqual(status["remaining_count"], 30)
        self.assertFalse(status["is_complete"])
        self.assertEqual(status["by_removal_reason"]["filename_or_file_artifact"]["total"], 10)
        self.assertEqual(status["by_removal_reason"]["unsupported_indicator_type"]["total"], 8)
        self.assertEqual(status["by_removal_reason"]["iso_timestamp"]["total"], 7)
        self.assertEqual(status["by_removal_reason"]["kubernetes_api_group"]["total"], 5)

    def test_frozen_artifacts_integrity(self) -> None:
        """Frozen evaluation files must match exact known SHA-256 digests."""
        frozen_hashes = {
            os.path.join("outputs", "v1_2_comparison", "domain_removal_review_sample.json"): "076e5560dbba21ffb4a377cecb4ea16aef96e04434230f28a28fb72ca4686c41",
            os.path.join("outputs", "entity_resolution_review_sample.json"): "46a272546b524fe254bcb89ce85125bb6f2d33812222933d78c464fb147e8cf6",
            os.path.join("outputs", "entity_resolution_review_annotated.json"): "a2850c53bf40c98304cfd036ff3555d47ce76e6eda904717bbde60bcf0c1a4b9",
            os.path.join("outputs", "entity_resolution_adjudication_metrics.json"): "27fc6160b1e8f0f9228ea8f2e32038054ba1523763f3c19a2fa9e39d2b4ecd8b",
            os.path.join("outputs", "manual_review_annotated.json"): "41d86c90387ca3a93ad730f09e3e056125e4edbcfd1d9727cc1505d3767e8601",
        }
        for rel_path, expected_hash in frozen_hashes.items():
            full_path = os.path.join(self.workspace_root, rel_path)
            self.assertTrue(os.path.exists(full_path), f"Missing frozen file: {full_path}")
            with open(full_path, "rb") as f:
                actual_hash = hashlib.sha256(f.read()).hexdigest()
            self.assertEqual(actual_hash, expected_hash, f"Integrity violation in {rel_path}")


if __name__ == "__main__":
    unittest.main()
