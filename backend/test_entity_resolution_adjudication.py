"""Unit test suite for Entity Resolution Manual Adjudication Workflow.

Verifies:
1. Original sample is never overwritten
2. Resume functionality preserves completed reviews
3. Invalid responses are strictly rejected
4. Candidate review accepts useful=true with should_merge=false (e.g. Industroyer variants)
5. Unresolved review schema validation
6. Evaluator refuses incomplete annotations
7. Provenance preservation denominator strictly excludes not_applicable
8. Original sample SHA-256 verification detects tampering
"""

import copy
import hashlib
import json
import os
import tempfile
import unittest
from datetime import datetime, timezone

from backend.analysis.entity_resolution_manual_review import (
    ERROR_CATEGORIES,
    MISS_REASONS,
    SEMANTIC_RELATIONS,
    compute_sha256,
    load_or_init_annotated_file,
    save_annotated_file,
)
from backend.analysis.entity_resolution_quality_evaluator import evaluate_adjudication_metrics
from backend.analysis.entity_resolution_review_status import get_review_status


class TestEntityResolutionAdjudication(unittest.TestCase):
    def setUp(self):
        self.workspace_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
        self.sample_file = os.path.join(self.workspace_root, "outputs", "entity_resolution_review_sample.json")
        self.temp_dir = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.temp_dir.cleanup()

    def _create_mock_sample_file(self, count: int = 50) -> str:
        """Create a mock 50-sample file for isolated tests."""
        mock_path = os.path.join(self.temp_dir.name, "mock_samples.json")
        samples = []
        for i in range(count):
            if i < 15:
                st = "DETERMINISTIC"
                sid = f"det-sample-{i+1:02d}"
            elif i < 30:
                st = "STRONG"
                sid = f"strong-sample-{i-14:02d}"
            elif i < 40:
                st = "CANDIDATE"
                sid = f"candidate-sample-{i-29:02d}"
            else:
                st = "NONE"
                sid = f"unresolved-sample-{i-39:02d}"

            samples.append({
                "sample_id": sid,
                "entity_type": "threat_actor" if i % 2 == 0 else "malware",
                "resolution_strength": st,
                "basis": f"Test basis {i}",
                "input_evidence": [{"evidence_id": f"ev-{i}", "source": "cti_realm", "raw_value": f"val_{i}", "normalized_value": f"val_{i}"}],
                "manual_review": None,
            })

        doc = {
            "metadata": {"sample_count": count},
            "samples": samples,
        }
        with open(mock_path, "w", encoding="utf-8") as f:
            json.dump(doc, f, indent=2)
        return mock_path

    def _create_fully_reviewed_doc(self, mock_sample_path: str) -> dict:
        """Generate a valid, fully-reviewed 50-sample doc."""
        with open(mock_sample_path, "r", encoding="utf-8") as f:
            doc = json.load(f)

        sha = compute_sha256(mock_sample_path)
        doc["metadata"] = {
            "original_sample_file": mock_sample_path,
            "original_sample_sha256": sha,
            "annotation_started_at": datetime.now(timezone.utc).isoformat(),
            "annotation_completed_at": datetime.now(timezone.utc).isoformat(),
            "reviewed_count": 50,
            "reviewer_type": "human",
            "annotation_guideline_version": "1.0",
        }

        for s in doc["samples"]:
            st = s["resolution_strength"]
            if st in ("DETERMINISTIC", "STRONG"):
                s["manual_review"] = {
                    "reviewed_at": datetime.now(timezone.utc).isoformat(),
                    "reviewer_type": "human",
                    "correct_entity_match": True,
                    "correct_entity_type": True,
                    "canonical_identity_correct": True,
                    "merge_should_happen": True,
                    "provenance_preserved": True,
                    "error_category": None,
                    "notes": "Valid merge",
                }
            elif st == "CANDIDATE":
                s["manual_review"] = {
                    "reviewed_at": datetime.now(timezone.utc).isoformat(),
                    "reviewer_type": "human",
                    "candidate_useful": True,
                    "semantic_relation": "variant_or_family_related",
                    "should_merge": False,
                    "candidate_basis_valid": True,
                    "notes": "Distinct variant pair",
                }
            else:  # NONE
                s["manual_review"] = {
                    "reviewed_at": datetime.now(timezone.utc).isoformat(),
                    "reviewer_type": "human",
                    "correctly_unresolved": True,
                    "known_match_exists": False,
                    "expected_canonical_entity_id": None,
                    "miss_reason": "truly_single_source",
                    "notes": "Genuine singleton",
                }

        return doc

    def test_original_sample_never_overwritten(self):
        """Original sample file SHA-256 must remain identical after loading and saving annotations."""
        self.assertTrue(os.path.exists(self.sample_file), "Review sample file must exist")
        sha_before = compute_sha256(self.sample_file)

        mock_annotated = os.path.join(self.temp_dir.name, "test_annotated.json")
        doc, _ = load_or_init_annotated_file(self.sample_file, mock_annotated)

        # Modify annotated doc and save
        doc["samples"][0]["manual_review"] = {
            "reviewed_at": datetime.now(timezone.utc).isoformat(),
            "reviewer_type": "human",
            "correct_entity_match": True,
            "correct_entity_type": True,
            "canonical_identity_correct": True,
            "merge_should_happen": True,
            "provenance_preserved": True,
            "notes": "Test review",
        }
        save_annotated_file(mock_annotated, doc)

        sha_after = compute_sha256(self.sample_file)
        self.assertEqual(sha_before, sha_after, "Original sample file was modified!")

    def test_resume_works(self):
        """Resuming a session must preserve existing reviews and correctly count remaining items."""
        mock_sample_path = self._create_mock_sample_file(count=50)
        mock_annotated = os.path.join(self.temp_dir.name, "resume_annotated.json")

        # Step 1: Initialize and review 3 samples
        doc1, _ = load_or_init_annotated_file(mock_sample_path, mock_annotated)
        for i in range(3):
            doc1["samples"][i]["manual_review"] = {
                "reviewed_at": datetime.now(timezone.utc).isoformat(),
                "reviewer_type": "human",
                "correct_entity_match": True,
                "correct_entity_type": True,
                "canonical_identity_correct": True,
                "merge_should_happen": True,
                "provenance_preserved": True,
                "notes": f"Reviewed sample {i}",
            }
        save_annotated_file(mock_annotated, doc1)

        # Step 2: Resume session by reloading
        doc2, _ = load_or_init_annotated_file(mock_sample_path, mock_annotated)
        self.assertEqual(doc2["metadata"]["reviewed_count"], 3)
        self.assertIsNotNone(doc2["samples"][0]["manual_review"])
        self.assertIsNotNone(doc2["samples"][1]["manual_review"])
        self.assertIsNotNone(doc2["samples"][2]["manual_review"])
        self.assertIsNone(doc2["samples"][3]["manual_review"])

        # Check status reporter
        status = get_review_status(mock_sample_path, mock_annotated)
        self.assertEqual(status["reviewed"], 3)
        self.assertEqual(status["remaining"], 47)
        self.assertFalse(status["is_complete"])

    def test_invalid_responses_rejected(self):
        """Invalid response categories must not match valid annotation options."""
        # Check ERROR_CATEGORIES
        self.assertIn("wrong_alias", ERROR_CATEGORIES)
        self.assertIn("representation_confusion", ERROR_CATEGORIES)
        self.assertNotIn("random_invalid_category", ERROR_CATEGORIES)

        # Check SEMANTIC_RELATIONS
        self.assertIn("same_entity", SEMANTIC_RELATIONS)
        self.assertIn("variant_or_family_related", SEMANTIC_RELATIONS)
        self.assertIn("contextually_related", SEMANTIC_RELATIONS)
        self.assertIn("unrelated", SEMANTIC_RELATIONS)
        self.assertNotIn("somewhat_similar", SEMANTIC_RELATIONS)

        # Check MISS_REASONS
        self.assertIn("no_authoritative_alias", MISS_REASONS)
        self.assertIn("normalization_gap", MISS_REASONS)
        self.assertIn("truly_single_source", MISS_REASONS)
        self.assertNotIn("dunno", MISS_REASONS)

    def test_candidate_review_allows_useful_true_and_should_merge_false(self):
        """Candidate review schema must allow candidate_useful=True while should_merge=False."""
        mock_sample_path = self._create_mock_sample_file(count=50)
        doc = self._create_fully_reviewed_doc(mock_sample_path)

        # Explicitly configure candidate samples as useful variants that should NOT merge
        for s in doc["samples"]:
            if s["resolution_strength"] == "CANDIDATE":
                s["manual_review"]["candidate_useful"] = True
                s["manual_review"]["should_merge"] = False
                s["manual_review"]["semantic_relation"] = "variant_or_family_related"

        results = evaluate_adjudication_metrics(doc, mock_sample_path)
        cand_res = results["candidate_relations"]

        self.assertEqual(cand_res["candidate_useful_count"], 10)
        self.assertEqual(cand_res["candidate_usefulness_rate"], 1.0)
        self.assertEqual(cand_res["should_merge_count"], 0)
        self.assertEqual(cand_res["candidate_should_merge_rate"], 0.0)
        self.assertEqual(cand_res["semantic_relation_distribution"].get("variant_or_family_related"), 10)

    def test_unresolved_schema_validation(self):
        """Unresolved entity decisions must conform to schema and accurately compute metrics."""
        mock_sample_path = self._create_mock_sample_file(count=50)
        doc = self._create_fully_reviewed_doc(mock_sample_path)

        # Configure 8 correctly unresolved singletons and 2 missed matches
        unres_items = [s for s in doc["samples"] if s["resolution_strength"] == "NONE"]
        for idx, s in enumerate(unres_items):
            if idx < 8:
                s["manual_review"]["correctly_unresolved"] = True
                s["manual_review"]["known_match_exists"] = False
                s["manual_review"]["miss_reason"] = "truly_single_source"
            else:
                s["manual_review"]["correctly_unresolved"] = False
                s["manual_review"]["known_match_exists"] = True
                s["manual_review"]["expected_canonical_entity_id"] = "threat_actor:G0034"
                s["manual_review"]["miss_reason"] = "no_authoritative_alias"

        results = evaluate_adjudication_metrics(doc, mock_sample_path)
        unres_res = results["unresolved_entities"]

        self.assertEqual(unres_res["correctly_unresolved_count"], 8)
        self.assertEqual(unres_res["correct_unresolved_rate"], 0.8)
        self.assertEqual(unres_res["known_match_exists_count"], 2)
        self.assertEqual(unres_res["missed_match_rate"], 0.2)
        self.assertEqual(unres_res["miss_reason_distribution"]["truly_single_source"], 8)
        self.assertEqual(unres_res["miss_reason_distribution"]["no_authoritative_alias"], 2)

    def test_evaluator_refuses_incomplete_annotation(self):
        """Evaluator must raise ValueError when annotation is incomplete."""
        mock_sample_path = self._create_mock_file = self._create_mock_sample_file(count=50)
        doc = self._create_fully_reviewed_doc(mock_sample_path)

        # Invalidate 1 sample
        doc["samples"][10]["manual_review"] = None

        with self.assertRaises(ValueError) as ctx:
            evaluate_adjudication_metrics(doc, mock_sample_path)
        self.assertIn("Annotation is incomplete", str(ctx.exception))

    def test_denominator_excludes_not_applicable(self):
        """Provenance preservation rate must strictly exclude not_applicable from denominator."""
        mock_sample_path = self._create_mock_sample_file(count=50)
        doc = self._create_fully_reviewed_doc(mock_sample_path)

        auto_samples = [s for s in doc["samples"] if s["resolution_strength"] in ("DETERMINISTIC", "STRONG")]
        # Out of 30 auto-samples:
        # 10 are "not_applicable"
        # 18 are True
        # 2 are False
        for idx, s in enumerate(auto_samples):
            if idx < 10:
                s["manual_review"]["provenance_preserved"] = "not_applicable"
            elif idx < 28:
                s["manual_review"]["provenance_preserved"] = True
            else:
                s["manual_review"]["provenance_preserved"] = False

        results = evaluate_adjudication_metrics(doc, mock_sample_path)
        prov_res = results["combined_auto_merges"]["provenance_preservation"]

        self.assertEqual(prov_res["applicable_count"], 20)  # 30 - 10 not_applicable = 20
        self.assertEqual(prov_res["preserved_count"], 18)
        self.assertEqual(prov_res["preservation_rate"], 0.9)  # 18 / 20 = 0.90

    def test_original_sample_sha_verification(self):
        """Evaluator must detect tampering if original sample SHA-256 differs from recorded hash."""
        mock_sample_path = self._create_mock_sample_file(count=50)
        doc = self._create_fully_reviewed_doc(mock_sample_path)

        # Alter recorded SHA in metadata
        doc["metadata"]["original_sample_sha256"] = "tampered_fake_sha256_hash_value"

        with self.assertRaises(ValueError) as ctx:
            evaluate_adjudication_metrics(doc, mock_sample_path)
        self.assertIn("Original sample SHA-256 mismatch", str(ctx.exception))


    def test_jump_to_existing_sample(self):
        """prompt_jump must locate valid sample IDs and return exact indices without altering reviews."""
        from unittest.mock import patch
        from backend.analysis.entity_resolution_manual_review import prompt_jump

        mock_sample_path = self._create_mock_sample_file(count=50)
        with open(mock_sample_path, "r", encoding="utf-8") as f:
            doc = json.load(f)
        sample_id_to_idx = {s["sample_id"]: i for i, s in enumerate(doc["samples"])}

        # Jump to det-sample-04 (index 3)
        with patch("builtins.input", return_value="det-sample-04"):
            target_idx = prompt_jump(sample_id_to_idx)
            self.assertEqual(target_idx, 3)

        # Jump to candidate-sample-02 (index 31)
        with patch("builtins.input", return_value="candidate-sample-02"):
            target_idx = prompt_jump(sample_id_to_idx)
            self.assertEqual(target_idx, 31)

        # Verify no samples were modified
        for s in doc["samples"]:
            self.assertIsNone(s.get("manual_review"))

    def test_editing_one_review_preserves_all_other_reviews(self):
        """Editing one review decision must overwrite only that sample and leave all other reviews intact."""
        mock_sample_path = self._create_mock_sample_file(count=50)
        mock_annotated = os.path.join(self.temp_dir.name, "edit_preserves_annotated.json")
        doc, _ = load_or_init_annotated_file(mock_sample_path, mock_annotated)

        # Pre-populate 5 reviews (samples 0 to 4)
        for i in range(5):
            doc["samples"][i]["manual_review"] = {
                "reviewed_at": datetime.now(timezone.utc).isoformat(),
                "reviewer_type": "human",
                "correct_entity_match": True,
                "correct_entity_type": True,
                "canonical_identity_correct": True,
                "merge_should_happen": True,
                "provenance_preserved": True,
                "notes": f"Original decision for sample {i}",
            }
        save_annotated_file(mock_annotated, doc)

        # Snapshot of sample 0, 1, 3, 4 before edit
        snapshot_0 = copy.deepcopy(doc["samples"][0]["manual_review"])
        snapshot_1 = copy.deepcopy(doc["samples"][1]["manual_review"])
        snapshot_3 = copy.deepcopy(doc["samples"][3]["manual_review"])
        snapshot_4 = copy.deepcopy(doc["samples"][4]["manual_review"])

        # Edit sample 2 ONLY: change to rejected merge
        doc["samples"][2]["manual_review"] = {
            "reviewed_at": datetime.now(timezone.utc).isoformat(),
            "reviewer_type": "human",
            "correct_entity_match": False,
            "correct_entity_type": True,
            "canonical_identity_correct": False,
            "merge_should_happen": False,
            "provenance_preserved": True,
            "error_category": "wrong_alias",
            "notes": "Edited decision: reject merge due to false alias",
        }
        save_annotated_file(mock_annotated, doc)

        # Reload from disk
        reloaded_doc, _ = load_or_init_annotated_file(mock_sample_path, mock_annotated)

        # Assert sample 2 was updated
        self.assertFalse(reloaded_doc["samples"][2]["manual_review"]["merge_should_happen"])
        self.assertEqual(reloaded_doc["samples"][2]["manual_review"]["error_category"], "wrong_alias")

        # Assert all other reviews remain completely preserved
        self.assertEqual(reloaded_doc["samples"][0]["manual_review"], snapshot_0)
        self.assertEqual(reloaded_doc["samples"][1]["manual_review"], snapshot_1)
        self.assertEqual(reloaded_doc["samples"][3]["manual_review"], snapshot_3)
        self.assertEqual(reloaded_doc["samples"][4]["manual_review"], snapshot_4)

        # Assert samples 5..49 are still unreviewed
        for i in range(5, 50):
            self.assertIsNone(reloaded_doc["samples"][i].get("manual_review"))

    def test_invalid_sample_id_rejected(self):
        """prompt_jump must reject non-existent or invalid sample IDs without crashing."""
        from unittest.mock import patch
        from backend.analysis.entity_resolution_manual_review import prompt_jump

        sample_id_to_idx = {"det-sample-01": 0, "det-sample-02": 1}

        # Non-existent ID
        with patch("builtins.input", return_value="invalid-id-999"):
            target_idx = prompt_jump(sample_id_to_idx)
            self.assertIsNone(target_idx)

        # Empty string (cancelled jump)
        with patch("builtins.input", return_value=""):
            target_idx = prompt_jump(sample_id_to_idx)
            self.assertIsNone(target_idx)

        # Malformed ID
        with patch("builtins.input", return_value="det-sample-03"):
            target_idx = prompt_jump(sample_id_to_idx)
            self.assertIsNone(target_idx)

    def test_original_entity_resolution_review_sample_remains_unchanged(self):
        """Original sample file outputs/entity_resolution_review_sample.json remains bitwise unchanged."""
        self.assertTrue(os.path.exists(self.sample_file))
        sha_initial = compute_sha256(self.sample_file)

        mock_annotated = os.path.join(self.temp_dir.name, "test_sha_protection.json")
        doc, _ = load_or_init_annotated_file(self.sample_file, mock_annotated)

        # Simulate editing multiple decisions and saving to annotated file
        doc["samples"][5]["manual_review"] = {
            "reviewed_at": datetime.now(timezone.utc).isoformat(),
            "reviewer_type": "human",
            "correct_entity_match": True,
            "correct_entity_type": True,
            "canonical_identity_correct": True,
            "merge_should_happen": True,
            "provenance_preserved": True,
            "notes": "Test review",
        }
        save_annotated_file(mock_annotated, doc)

        sha_final = compute_sha256(self.sample_file)
        self.assertEqual(sha_initial, sha_final, "outputs/entity_resolution_review_sample.json was altered!")


if __name__ == "__main__":
    unittest.main()

