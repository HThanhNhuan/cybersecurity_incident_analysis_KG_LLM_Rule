"""Regression test suite for Entity/Evidence Quality v1.2 fixes.

Verifies the 5 baseline failure cases identified during manual adjudication:
1. det-sample-04: ISO timestamps (2024-10-15T06:34:43.000000+0000) are never domains.
2. det-sample-15: Filename artifact (67065b4c84713_Javiles.exe) is never a domain.
3. strong-sample-07, 11, 13: Kubernetes API groups (authorization.k8s.io, rbac.authorization.k8s.io,
   admissionregistration.k8s.io) in K8s context are never emitted as network domain IOCs.
4. Over-filtering safeguards: legitimate domains (example.com, evil-c2.net, target.io) pass.
5. Provenance and raw values preservation for all evidence records.
"""

import unittest
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from backend.adapters.base_adapter import RawSourceRecord
from backend.extractors.cti_text_evidence_extractor import CTITextEvidenceExtractor
from backend.extractors.structured_evidence_extractor import StructuredEvidenceExtractor
from backend.models.canonical_entity import ResolutionStrength
from backend.models.evidence import (
    EvidenceConfidence,
    EvidenceEntityRef,
    EvidenceProvenance,
    EvidenceRole,
    EvidenceSource,
    EvidenceType,
    UnifiedEvidenceRecord,
)
from backend.services.entity_resolution_service import EntityResolutionService
from backend.services.normalization_service import NormalizationService


def make_raw_record(
    source: EvidenceSource,
    source_collection: str,
    source_record_id: str,
    source_object_type: str,
    raw_record: Optional[Dict[str, Any]] = None,
    raw_text: Optional[str] = None,
    metadata: Optional[Dict[str, Any]] = None,
) -> RawSourceRecord:
    return RawSourceRecord(
        source=source,
        source_collection=source_collection,
        source_record_id=source_record_id,
        source_object_type=source_object_type,
        source_file="test_source.json",
        source_path="datasets/test_source.json",
        raw_record=raw_record or {},
        raw_text=raw_text or "",
        metadata=metadata or {},
    )


def make_evidence_record(
    evidence_id: str,
    source: EvidenceSource,
    evidence_type: EvidenceType,
    raw_value: str,
    normalized_value: str,
    entity_refs: Optional[List[EvidenceEntityRef]] = None,
    metadata: Optional[Dict[str, Any]] = None,
) -> UnifiedEvidenceRecord:
    prov = EvidenceProvenance(
        source=source,
        source_collection="test_collection",
        source_object_type="test_object",
        source_file="test_file.json",
        source_path="datasets/test_file.json",
        source_record_id="test_rec_01",
        original_value=raw_value,
        extracted_at=datetime.now(timezone.utc),
    )
    return UnifiedEvidenceRecord(
        evidence_id=evidence_id,
        evidence_role=EvidenceRole.SOURCE_CLAIM,
        evidence_type=evidence_type,
        source=source,
        raw_value=raw_value,
        normalized_value=normalized_value,
        context=f"Context for {raw_value}",
        entity_refs=entity_refs or [],
        provenance=prov,
        confidence=EvidenceConfidence(),
        quality_flags=[],
        metadata=metadata or {},
    )


class TestEntityQualityV12(unittest.TestCase):
    def setUp(self):
        self.norm = NormalizationService()
        self.resolver = EntityResolutionService(normalization_service=self.norm)
        self.struct_extractor = StructuredEvidenceExtractor()
        # Mock/stub catalog for CTI extractor to avoid reloading entire STIX bundle
        mock_catalog = {
            "techniques": {"T1036": "Masquerading"},
            "tactics": {"TA0005": "Defense Evasion"},
            "aliases": {},
        }
        self.cti_extractor = CTITextEvidenceExtractor(mitre_catalog=mock_catalog)

    # =========================================================================
    # 1. det-sample-04: ISO Timestamps are not Domains
    # =========================================================================

    def test_det_sample_04_timestamp_rejected_by_normalization_service(self):
        ts_1 = "2024-10-15T06:34:43.000000+0000"
        ts_2 = "2024-10-15T06:50:33.000000+0000"
        with self.assertRaises(ValueError):
            self.norm.normalize_domain(ts_1)
        with self.assertRaises(ValueError):
            self.norm.normalize_domain(ts_2)

    def test_det_sample_04_digitalside_datetime_extracted_as_source_context(self):
        raw_rec = make_raw_record(
            source=EvidenceSource.DIGITALSIDE,
            source_collection="digitalside_misp",
            source_record_id="attr-ts-001",
            source_object_type="misp_attribute",
            raw_record={
                "type": "datetime",
                "value": "2024-10-15T06:34:43.000000+0000",
                "category": "Other",
            },
            metadata={"representation_type": "misp", "parent_event_uuid": "evt-001"},
        )
        res = self.struct_extractor.extract(raw_rec)
        self.assertEqual(len(res.evidence_records), 1)
        ev = res.evidence_records[0]
        self.assertEqual(ev.evidence_type, EvidenceType.SOURCE_CONTEXT)
        self.assertEqual(ev.raw_value, "2024-10-15T06:34:43.000000+0000")
        self.assertEqual(ev.metadata.get("is_indicator"), False)
        self.assertEqual(ev.metadata.get("indicator_type"), "datetime")
        self.assertEqual(len(ev.entity_refs), 0)

    def test_det_sample_04_resolver_never_creates_timestamp_domain_canonical(self):
        raw_rec = make_raw_record(
            source=EvidenceSource.DIGITALSIDE,
            source_collection="digitalside_misp",
            source_record_id="attr-ts-001",
            source_object_type="misp_attribute",
            raw_record={
                "type": "datetime",
                "value": "2024-10-15T06:34:43.000000+0000",
            },
            metadata={"representation_type": "misp"},
        )
        ev = self.struct_extractor.extract(raw_rec).evidence_records[0]
        canonical_entities, _, metrics, _ = self.resolver.resolve_evidence_catalog([ev])
        self.assertEqual(len(canonical_entities), 0)
        self.assertEqual(metrics["total_canonical_entities"], 0)

    # =========================================================================
    # 2. det-sample-15: Filenames are not Domains
    # =========================================================================

    def test_det_sample_15_filename_rejected_by_normalization_service(self):
        fn = "67065b4c84713_Javiles.exe"
        with self.assertRaises(ValueError):
            self.norm.normalize_domain(fn)

    def test_det_sample_15_digitalside_filename_extracted_as_observation(self):
        raw_rec = make_raw_record(
            source=EvidenceSource.DIGITALSIDE,
            source_collection="digitalside_csv",
            source_record_id="attr-fn-001",
            source_object_type="csv_attribute",
            raw_record={
                "type": "filename",
                "value": "67065b4c84713_Javiles.exe",
            },
            metadata={"representation_type": "csv"},
        )
        res = self.struct_extractor.extract(raw_rec)
        self.assertEqual(len(res.evidence_records), 1)
        ev = res.evidence_records[0]
        self.assertEqual(ev.evidence_type, EvidenceType.OBSERVATION)
        self.assertEqual(ev.raw_value, "67065b4c84713_Javiles.exe")
        self.assertEqual(ev.metadata.get("is_indicator"), False)
        self.assertEqual(ev.metadata.get("indicator_type"), "filename")
        self.assertEqual(len(ev.entity_refs), 0)

    def test_det_sample_15_resolver_never_creates_filename_domain_canonical(self):
        raw_rec = make_raw_record(
            source=EvidenceSource.DIGITALSIDE,
            source_collection="digitalside_csv",
            source_record_id="attr-fn-001",
            source_object_type="csv_attribute",
            raw_record={
                "type": "filename",
                "value": "67065b4c84713_Javiles.exe",
            },
            metadata={"representation_type": "csv"},
        )
        ev = self.struct_extractor.extract(raw_rec).evidence_records[0]
        canonical_entities, _, metrics, _ = self.resolver.resolve_evidence_catalog([ev])
        self.assertEqual(len(canonical_entities), 0)
        self.assertEqual(metrics["total_canonical_entities"], 0)

    # =========================================================================
    # 3. strong-sample-07, 11, 13: Kubernetes API groups are not Domain IOCs
    # =========================================================================

    def test_k8s_api_groups_filtered_in_cti_text_extractor(self):
        k8s_text = (
            'The attacker sent an API request to the URI '
            '"/apis/authorization.k8s.io/v1/selfsubjectrulesreviews" and created '
            'ClusterRoles in the rbac.authorization.k8s.io API with excessive permissions. '
            'Additionally, admissionregistration.k8s.io ValidatingWebhookConfiguration was registered.'
        )
        rec = make_raw_record(
            source=EvidenceSource.CTI_REALM,
            source_collection="reports",
            source_record_id="report-k8s-01",
            source_object_type="report_text",
            raw_text=k8s_text,
        )
        res = self.cti_extractor.extract(rec)

        domain_records = [
            e for e in res.evidence_records
            if any(r.entity_type == "domain" for r in e.entity_refs)
        ]
        domain_values = [e.normalized_value for e in domain_records]

        self.assertNotIn("authorization.k8s.io", domain_values)
        self.assertNotIn("rbac.authorization.k8s.io", domain_values)
        self.assertNotIn("admissionregistration.k8s.io", domain_values)

        # Confirm they are recorded in skipped_items with explicit reason
        skipped_reasons = {s.item_value: s.reason for s in res.skipped_items}
        self.assertEqual(
            skipped_reasons.get("authorization.k8s.io"),
            "kubernetes_api_group_namespace",
        )
        self.assertEqual(
            skipped_reasons.get("rbac.authorization.k8s.io"),
            "kubernetes_api_group_namespace",
        )
        self.assertEqual(
            skipped_reasons.get("admissionregistration.k8s.io"),
            "kubernetes_api_group_namespace",
        )

    def test_k8s_api_groups_not_inferred_as_domain_in_resolver(self):
        fake_rec = make_evidence_record(
            evidence_id="ev-k8s-01",
            source=EvidenceSource.CTI_REALM,
            evidence_type=EvidenceType.INDICATOR,
            raw_value="authorization.k8s.io",
            normalized_value="authorization.k8s.io",
        )
        inferred = self.resolver._infer_indicator_entity_type("authorization.k8s.io", fake_rec)
        self.assertIsNone(inferred)

        inferred_rbac = self.resolver._infer_indicator_entity_type("rbac.authorization.k8s.io", fake_rec)
        self.assertIsNone(inferred_rbac)

    # =========================================================================
    # 4. Safeguards against Over-Filtering: Legitimate Domains & IOCs Still Work
    # =========================================================================

    def test_legitimate_domains_pass_normalization(self):
        cases = [
            ("example.com", "example.com"),
            ("evil-c2.net", "evil-c2.net"),
            ("login.microsoft.com", "login.microsoft.com"),
            ("raw.githubusercontent.com", "raw.githubusercontent.com"),
            ("c2-server.io", "c2-server.io"),
            ("target-corp.io", "target-corp.io"),
            ("attacker.evil.org:8080", "attacker.evil.org"),
            ("https://sub.domain.co.uk/path", "sub.domain.co.uk"),
        ]
        for raw, expected in cases:
            norm = self.norm.normalize_domain(raw)
            self.assertEqual(norm, expected)

    def test_legitimate_domains_extracted_from_cti_text(self):
        text = "The malware connected to C2 domain evil-c2.net and downloaded payload from bad-infra.io."
        rec = make_raw_record(
            source=EvidenceSource.CTI_REALM,
            source_collection="reports",
            source_record_id="report-c2-01",
            source_object_type="report_text",
            raw_text=text,
        )
        res = self.cti_extractor.extract(rec)
        domain_vals = {e.normalized_value for e in res.evidence_records if e.metadata.get("indicator_type") == "domain"}
        self.assertIn("evil-c2.net", domain_vals)
        self.assertIn("bad-infra.io", domain_vals)

    def test_existing_ioc_types_unaffected(self):
        # IPv4
        self.assertEqual(self.norm.normalize_ipv4("192.168.1.1"), "192.168.1.1")
        # Hashes
        h = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        self.assertEqual(self.norm.normalize_hash(h), h)
        # CVE
        self.assertEqual(self.norm.normalize_cve("cve-2023-1234"), "CVE-2023-1234")
        # MITRE ATT&CK
        self.assertEqual(self.norm.normalize_attack_technique("t1059.001"), "T1059.001")


    # =========================================================================
    # 5. v1.2.1 Correctness Patch Tests: .zip Domains, Structural Filename, Imphash
    # =========================================================================

    def test_zip_domain_accepted_by_normalization_service(self):
        val = self.norm.normalize_domain("conn.masjesu.zip")
        self.assertEqual(val, "conn.masjesu.zip")

    def test_resolver_recognizes_zip_domain_indicator(self):
        rec = make_evidence_record(
            evidence_id="ev-zip-01",
            source=EvidenceSource.DIGITALSIDE,
            evidence_type=EvidenceType.INDICATOR,
            raw_value="conn.masjesu.zip",
            normalized_value="conn.masjesu.zip",
            metadata={"ioc_type": "domain", "indicator_type": "domain"},
        )
        inferred = self.resolver._infer_indicator_entity_type("conn.masjesu.zip", rec)
        self.assertEqual(inferred, "domain")

        canonical_entities, _, metrics, _ = self.resolver.resolve_evidence_catalog([rec])
        self.assertEqual(len(canonical_entities), 1)
        self.assertEqual(canonical_entities[0].entity_type, "domain")
        self.assertEqual(canonical_entities[0].canonical_value, "conn.masjesu.zip")

    def test_structural_filename_rejection(self):
        # 67065b4c84713_Javiles.exe has underscore and non-TLD extension
        with self.assertRaises(ValueError):
            self.norm.normalize_domain("67065b4c84713_Javiles.exe")

        rec = make_evidence_record(
            evidence_id="ev-fn-01",
            source=EvidenceSource.DIGITALSIDE,
            evidence_type=EvidenceType.INDICATOR,
            raw_value="67065b4c84713_Javiles.exe",
            normalized_value="67065b4c84713_Javiles.exe",
            metadata={"ioc_type": "filename", "indicator_type": "filename"},
        )
        inferred = self.resolver._infer_indicator_entity_type("67065b4c84713_Javiles.exe", rec)
        self.assertIsNone(inferred)

    def test_valid_io_domains_accepted(self):
        self.assertEqual(self.norm.normalize_domain("target-corp.io"), "target-corp.io")
        self.assertEqual(self.norm.normalize_domain("security-research.io"), "security-research.io")

    def test_imphash_preserved_in_evidence_but_not_coerced_to_md5(self):
        raw_rec = make_raw_record(
            source=EvidenceSource.DIGITALSIDE,
            source_collection="digitalside_csv",
            source_record_id="attr-imp-001",
            source_object_type="csv_attribute",
            raw_record={
                "type": "imphash",
                "value": "f34d5f2d4577ed6d9ceec516c1f5a744",
            },
            metadata={"representation_type": "csv"},
        )
        res = self.struct_extractor.extract(raw_rec)
        self.assertEqual(len(res.evidence_records), 1)
        ev = res.evidence_records[0]
        # Raw value and provenance are 100% preserved
        self.assertEqual(ev.raw_value, "f34d5f2d4577ed6d9ceec516c1f5a744")
        self.assertEqual(ev.metadata.get("indicator_type"), "imphash")
        self.assertEqual(ev.provenance.source_record_id, "attr-imp-001")

        # In resolver: imphash is recorded under unsupported ontology and NOT coerced to md5
        inferred = self.resolver._infer_indicator_entity_type(ev.raw_value, ev)
        self.assertIsNone(inferred)

        canonical_entities, _, metrics, _ = self.resolver.resolve_evidence_catalog([ev])
        self.assertEqual(len(canonical_entities), 0)
        self.assertEqual(metrics["total_canonical_entities"], 0)


if __name__ == "__main__":
    unittest.main()

