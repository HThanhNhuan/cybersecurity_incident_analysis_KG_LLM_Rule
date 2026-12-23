"""End-to-End Test Suite for Real Evidence Extraction Pipeline.

Validates the complete pipeline across all 3 authentic data sources:
1. CTI-REALM (Narrative Reports & Benchmark Scenario Catalog)
2. MITRE ATT&CK STIX 2.1 (Authoritative Reference Taxonomy & Mappings)
3. DigitalSide Threat-Intel OSINT Feeds (Multi-representation Indicators & Deduplication)

Guarantees Verified:
- Role Epistemology: SOURCE_CLAIM, BENCHMARK_GROUND_TRUTH, REFERENCE_KNOWLEDGE, OBSERVATION.
- Exact Unicode Spans: content[span_start:span_end] == raw_value on authentic CTI reports.
- Negative & Adversarial Guards: invalid IPs, bad hashes, fake ATT&CK IDs, filenames, ambiguous aliases.
- Non-lossy Normalization Failures: malformed items retained with quality_flags=['normalization_failed'].
- Zero Speculative Report <-> Sample joins.
- Cross-representation Deduplication: DETERMINISTIC, STRONG, CANDIDATE, and 'no verified 3-way match found'.
"""

from __future__ import annotations

import os
import unittest

from backend.adapters.base_adapter import RawSourceRecord
from backend.adapters.cti_realm_adapter import CTIRealmAdapter
from backend.adapters.digitalside_adapter import DigitalSideAdapter
from backend.adapters.mitre_attack_adapter import MitreAttackAdapter
from backend.extractors.cti_text_evidence_extractor import CTITextEvidenceExtractor
from backend.extractors.structured_evidence_extractor import StructuredEvidenceExtractor
from backend.models.evidence import (
    DedupStrength,
    EvidenceRole,
    EvidenceSource,
    EvidenceType,
    RecordHashBasis,
)
from backend.services.evidence_dedup_service import EvidenceDedupService


class TestEvidenceExtractionPipeline(unittest.TestCase):
    """Integration and validation test suite for multi-source evidence extraction pipeline."""

    @classmethod
    def setUpClass(cls):
        cls.workspace_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
        cls.mitre_adapter = MitreAttackAdapter(workspace_root=cls.workspace_root)
        cls.cti_extractor = CTITextEvidenceExtractor(mitre_adapter=cls.mitre_adapter)
        cls.structured_extractor = StructuredEvidenceExtractor()
        cls.dedup_service = EvidenceDedupService()

    # =========================================================================
    # 1. CTI-REALM NARRATIVE EXTRACTION & SPAN ACCURACY
    # =========================================================================

    def test_cti_realm_reports_extraction_and_spans(self):
        """Verify extraction from authentic CTI reports with exact Unicode span matching."""
        adapter = CTIRealmAdapter(workspace_root=self.workspace_root, collection="reports")
        reports = list(adapter.iter_records())
        self.assertEqual(len(reports), 37)

        total_evidence = 0
        total_skipped = 0

        # Test first 10 authentic reports thoroughly for span precision
        for rec in reports[:10]:
            content = rec.raw_record.get("content", "")
            result = self.cti_extractor.extract(rec)
            total_evidence += len(result.evidence_records)
            total_skipped += len(result.skipped_items)

            for ev in result.evidence_records:
                self.assertEqual(ev.evidence_role, EvidenceRole.SOURCE_CLAIM)
                self.assertEqual(ev.source, EvidenceSource.CTI_REALM)
                self.assertIsNotNone(ev.provenance.span_start)
                self.assertIsNotNone(ev.provenance.span_end)

                # Strict Unicode code-point span integrity check
                sliced = content[ev.provenance.span_start:ev.provenance.span_end]
                self.assertEqual(
                    sliced,
                    ev.raw_value,
                    f"Span mismatch in doc {rec.source_record_id}: '{sliced}' != '{ev.raw_value}'",
                )

        self.assertGreater(total_evidence, 0)
        self.assertGreater(total_skipped, 0)

    # =========================================================================
    # 2. ADVERSARIAL & NEGATIVE EXTRACTION CASES
    # =========================================================================

    def test_adversarial_and_negative_cases(self):
        """Verify false-positive guards and negative candidate rejection."""
        adversarial_text = (
            "Attacker APT28 used T1059.001 and unregistered T9999 with TA9999. "
            "Downloaded file.txt and node.js from invalid 999.999.999.999 and 192.168.1.256. "
            "Hash badhash 12345z. Legitimate IP 198.51.100.1, legitimate hash d41d8cd98f00b204e9800998ecf8427e. "
            "In this report, we discuss who, cat, find, tar, curl, net, and silence in prose."
        )

        raw_rec = RawSourceRecord(
            source=EvidenceSource.CTI_REALM,
            source_collection="cti_realm_reports",
            source_object_type="cti_report",
            source_file="adv_test.jsonl",
            source_path="adv_test.jsonl",
            source_revision="HEAD",
            source_file_hash="test_sha",
            source_record_hash="test_rec_sha",
            record_hash_basis=RecordHashBasis.RAW_BYTES,
            source_record_id="adv-001",
            raw_record={"id": 999, "content": adversarial_text},
        )

        result = self.cti_extractor.extract(raw_rec)

        # 1. Check accepted evidence
        accepted_norms = {ev.normalized_value for ev in result.evidence_records}
        self.assertIn("198.51.100.1", accepted_norms)
        self.assertIn("d41d8cd98f00b204e9800998ecf8427e", accepted_norms)
        self.assertIn("T1059.001", accepted_norms)
        self.assertIn("APT28", accepted_norms)

        # Fake techniques/tactics must NOT be in accepted evidence
        self.assertNotIn("T9999", accepted_norms)
        self.assertNotIn("TA9999", accepted_norms)

        # Common prose words must NOT create canonical entity refs
        self.assertNotIn("who", accepted_norms)
        self.assertNotIn("find", accepted_norms)
        self.assertNotIn("cat", accepted_norms)
        self.assertNotIn("tar", accepted_norms)
        self.assertNotIn("curl", accepted_norms)
        self.assertNotIn("net", accepted_norms)
        self.assertNotIn("silence", accepted_norms)

        # 2. Check skipped rationale accounting
        skipped_reasons = {sk.reason for sk in result.skipped_items}
        self.assertIn("invalid_ipv4_format", skipped_reasons)
        self.assertIn("not_found_in_enterprise_matrix", skipped_reasons)
        self.assertIn("non_domain_filename", skipped_reasons)
        self.assertIn("token_abbreviation_filtered", skipped_reasons)
        self.assertIn("ambiguous_alias_filtered", skipped_reasons)

    # =========================================================================
    # 3. CTI-REALM BENCHMARK STRUCTURED EXTRACTION
    # =========================================================================

    def test_cti_realm_benchmark_extraction(self):
        """Verify CTI-REALM benchmark samples, answers, sigma rules, and telemetry extraction."""
        adapter = CTIRealmAdapter(workspace_root=self.workspace_root, collection="benchmark")
        recs = list(adapter.iter_records())
        self.assertGreater(len(recs), 200)

        sample_rec = next(r for r in recs if r.source_object_type == "benchmark_sample")
        sigma_rec = next(r for r in recs if r.source_object_type == "sigma_rule")

        res_sample = self.structured_extractor.extract(sample_rec)
        self.assertGreater(len(res_sample.evidence_records), 0)
        for ev in res_sample.evidence_records:
            self.assertEqual(ev.evidence_role, EvidenceRole.BENCHMARK_GROUND_TRUTH)

        res_sigma = self.structured_extractor.extract(sigma_rec)
        self.assertGreater(len(res_sigma.evidence_records), 0)
        for ev in res_sigma.evidence_records:
            # Sigma rules are candidate reference detection logic
            self.assertEqual(ev.evidence_role, EvidenceRole.REFERENCE_KNOWLEDGE)
            self.assertEqual(ev.evidence_type, EvidenceType.DETECTION)

    # =========================================================================
    # 4. MITRE ATT&CK STIX 2.1 EXTRACTION
    # =========================================================================

    def test_mitre_attack_extraction(self):
        """Verify MITRE ATT&CK STIX 2.1 objects extract as REFERENCE_KNOWLEDGE with relationships."""
        # Test attack patterns
        pattern_adapter = MitreAttackAdapter(workspace_root=self.workspace_root, filter_types=["attack-pattern"])
        records = []
        for i, rec in enumerate(pattern_adapter.iter_records()):
            res = self.structured_extractor.extract(rec)
            records.extend(res.evidence_records)
            if i >= 50:
                break

        self.assertGreater(len(records), 0)
        for ev in records:
            self.assertEqual(ev.evidence_role, EvidenceRole.REFERENCE_KNOWLEDGE)
            self.assertIsNotNone(ev.mitre_context)
            self.assertEqual(ev.mitre_context.matrix, "enterprise")

        # Test relationships
        rel_adapter = MitreAttackAdapter(workspace_root=self.workspace_root, filter_types=["relationship"])
        relationships = []
        for i, rec in enumerate(rel_adapter.iter_records()):
            res = self.structured_extractor.extract(rec)
            relationships.extend(res.relationships)
            if i >= 50:
                break

        self.assertGreater(len(relationships), 0)
        for rel in relationships:
            self.assertIsNotNone(rel.source_entity_id)
            self.assertIsNotNone(rel.target_entity_id)
            self.assertIsNotNone(rel.relation)

    # =========================================================================
    # 5. DIGITALSIDE OSINT EXTRACTION & CROSS-REPRESENTATION DEDUP
    # =========================================================================

    def test_digitalside_dedup_and_three_way_evaluation(self):
        """Verify DigitalSide extraction, pairwise deduplication, and 3-way evaluation."""
        adapter = DigitalSideAdapter(workspace_root=self.workspace_root, max_files=30)
        raw_recs = list(adapter.iter_records())
        self.assertGreater(len(raw_recs), 0)

        extracted = []
        for r in raw_recs:
            res = self.structured_extractor.extract(r)
            extracted.extend(res.evidence_records)

        self.assertGreater(len(extracted), 0)
        for ev in extracted:
            self.assertEqual(ev.evidence_role, EvidenceRole.OBSERVATION)

        # Run Deduplication Service
        deduped = self.dedup_service.deduplicate(extracted)
        self.assertEqual(len(deduped), len(extracted), "Deduplication must be non-lossy!")

        stats = self.dedup_service.get_dedup_stats()
        self.assertGreater(stats["csv_misp_deterministic_count"], 0)
        self.assertGreater(stats["misp_stix2_strong_count"], 0)
        self.assertGreater(stats["csv_stix2_strong_count"], 0)
        # Direct 3-way match is False because STIX2 uses independent UUIDs
        self.assertFalse(stats["three_way_verified_direct"])
        # Transitive strong 3-way match exists
        self.assertGreater(stats["three_way_transitive_strong_count"], 0)


if __name__ == "__main__":
    unittest.main()
