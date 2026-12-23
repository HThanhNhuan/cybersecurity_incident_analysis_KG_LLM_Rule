"""Test suite for Real Source Adapters.

Validates that CTIRealmAdapter, MitreAttackAdapter, and DigitalSideAdapter:
1. Parse 100% authentic data from disk without mock objects.
2. Produce RawSourceRecord instances carrying complete provenance and deterministic hashes.
3. Keep the adapter layer purely mechanical without premature semantic role/type assignments.
4. Verify dynamic MITRE versioning (Enterprise ATT&CK 19.2, spec 3.3.0, TA0005 'Stealth').
5. Verify MISP parent event/object UUID linkages.
6. Verify CTI-REALM collection isolation (reports vs benchmark).
"""

from __future__ import annotations

import os
import unittest

from backend.adapters.base_adapter import RawSourceRecord
from backend.adapters.cti_realm_adapter import CTIRealmAdapter
from backend.adapters.digitalside_adapter import DigitalSideAdapter
from backend.adapters.mitre_attack_adapter import MitreAttackAdapter
from backend.models.evidence import EvidenceSource, RecordHashBasis, compute_record_hash


class TestSourceAdapters(unittest.TestCase):
    """Integration and validation test suite for raw source adapters."""

    @classmethod
    def setUpClass(cls):
        # Determine workspace root
        cls.workspace_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))

    # =========================================================================
    # 1. CTI-REALM ADAPTER TESTS
    # =========================================================================

    def test_cti_realm_reports_collection(self):
        """Verify CTI-REALM reports adapter reads all 37 authentic narrative reports."""
        adapter = CTIRealmAdapter(workspace_root=self.workspace_root, collection="reports")
        self.assertTrue(adapter.validate_source())
        self.assertEqual(adapter.count_records(), 37)

        records = list(adapter.iter_records())
        self.assertEqual(len(records), 37)

        for rec in records:
            self.assertIsInstance(rec, RawSourceRecord)
            self.assertEqual(rec.source, EvidenceSource.CTI_REALM)
            self.assertEqual(rec.source_collection, "cti_realm_reports")
            self.assertEqual(rec.source_object_type, "cti_report")
            self.assertIsNotNone(rec.source_record_id)
            self.assertIsNotNone(rec.source_file_hash)
            self.assertIsNotNone(rec.source_record_hash)
            self.assertEqual(rec.record_hash_basis, RecordHashBasis.RAW_JSONL_LINE)
            self.assertEqual(rec.hash_algorithm, "sha256")
            self.assertIn("content", rec.raw_record)
            self.assertGreater(len(rec.raw_record["content"]), 0)

    def test_cti_realm_benchmark_collection(self):
        """Verify CTI-REALM benchmark adapter reads samples, answers, sigma rules, and telemetry."""
        adapter = CTIRealmAdapter(workspace_root=self.workspace_root, collection="benchmark")
        self.assertTrue(adapter.validate_source())

        obj_types = set()
        count = 0
        for rec in adapter.iter_records():
            count += 1
            obj_types.add(rec.source_object_type)
            self.assertEqual(rec.source_collection, "cti_realm_benchmark")
            self.assertIsNotNone(rec.source_record_hash)

        self.assertIn("benchmark_sample", obj_types)
        self.assertIn("sigma_rule", obj_types)
        self.assertIn("telemetry_table", obj_types)
        self.assertGreaterEqual(count, 50 + 162 + 12)

    def test_cti_realm_hash_reproducibility(self):
        """Verify source_record_hash is strictly reproducible from raw bytes."""
        adapter = CTIRealmAdapter(workspace_root=self.workspace_root, collection="reports")
        rec = next(adapter.iter_records())
        # Recompute hash directly
        raw_line_bytes = rec.metadata.get("raw_line_bytes")
        if raw_line_bytes:
            recomputed = compute_record_hash(raw_line_bytes, RecordHashBasis.RAW_JSONL_LINE)
            self.assertEqual(rec.source_record_hash, recomputed)

    # =========================================================================
    # 2. MITRE ATT&CK ADAPTER TESTS
    # =========================================================================

    def test_mitre_attack_adapter_version_and_objects(self):
        """Verify dynamic MITRE ATT&CK version extraction and authentic STIX objects."""
        adapter = MitreAttackAdapter(workspace_root=self.workspace_root)
        self.assertTrue(adapter.validate_source())

        recs = []
        ta0005_record = None
        for i, r in enumerate(adapter.iter_records()):
            recs.append(r)
            if r.source_object_type == "x-mitre-tactic" and r.metadata.get("external_id") == "TA0005":
                ta0005_record = r
            if i >= 1000 and ta0005_record is not None:
                break

        self.assertIsNotNone(ta0005_record)
        # TA0005 in local STIX 2.1 is named 'Stealth'
        self.assertEqual(ta0005_record.metadata.get("name"), "Stealth")
        self.assertEqual(ta0005_record.metadata.get("raw_source_name"), "mitre-attack")
        self.assertEqual(ta0005_record.metadata.get("external_id"), "TA0005")

        # Dynamic versioning from collection metadata
        col_meta = adapter.collection_metadata
        self.assertIsNotNone(col_meta.get("x_mitre_version"))
        self.assertEqual(col_meta.get("x_mitre_version"), "19.2")
        self.assertEqual(col_meta.get("x_mitre_attack_spec_version"), "3.3.0")

    def test_mitre_attack_canonical_json_hash(self):
        """Verify MITRE ATT&CK records compute deterministic SHA-256 via canonical JSON."""
        adapter = MitreAttackAdapter(workspace_root=self.workspace_root)
        rec = next(adapter.iter_records())
        self.assertEqual(rec.record_hash_basis, RecordHashBasis.CANONICAL_JSON)
        recomputed = compute_record_hash(rec.raw_record, RecordHashBasis.CANONICAL_JSON)
        self.assertEqual(rec.source_record_hash, recomputed)

    # =========================================================================
    # 3. DIGITALSIDE ADAPTER TESTS
    # =========================================================================

    def test_digitalside_representations_and_parent_linkage(self):
        """Verify DigitalSide adapter streams CSV, MISP, and STIX2 with parent linkages."""
        adapter = DigitalSideAdapter(workspace_root=self.workspace_root, max_files=20)
        self.assertTrue(adapter.validate_source())

        records = list(adapter.iter_records())
        self.assertGreater(len(records), 0)

        obj_types = set(r.source_object_type for r in records)
        self.assertTrue(any("csv" in ot for ot in obj_types))
        self.assertTrue(any("misp" in ot for ot in obj_types))
        self.assertTrue(any("stix2" in ot for ot in obj_types))

        # Check MISP parent linkages
        misp_attr_records = [r for r in records if r.source_object_type in ("misp_attribute", "misp_object_attribute")]
        self.assertGreater(len(misp_attr_records), 0)
        for r in misp_attr_records:
            self.assertIn("parent_event_uuid", r.metadata)
            self.assertIsNotNone(r.metadata["parent_event_uuid"])
            if r.source_object_type == "misp_object_attribute":
                self.assertIn("parent_object_uuid", r.metadata)
                self.assertIsNotNone(r.metadata["parent_object_uuid"])


if __name__ == "__main__":
    unittest.main()
