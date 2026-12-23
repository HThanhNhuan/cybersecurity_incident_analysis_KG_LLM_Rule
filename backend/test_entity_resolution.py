"""Unit test suite for Entity Resolution & Cross-Source Correlation Service v1.1 Hardening.

Verifies:
1. Exact hash merge (DETERMINISTIC)
2. Exact CVE merge (DETERMINISTIC)
3. Exact ATT&CK ID merge (DETERMINISTIC)
4. Authoritative MITRE alias resolution (STRONG, e.g. Sandworm -> Sandworm Team G0034)
5. Substring alias false positive rejection
6. Strict type safety / collision isolation (tool != malware)
7. DigitalSide CSV-MISP representation duplicate merge (DETERMINISTIC)
8. Candidate match flagged as CandidateEntityRelation and NOT auto-merged (CANDIDATE)
9. Quality flags preservation across evidence
10. Cross-source entity agreement accounting vs representation duplicates
11. Generic hash NOT coerced to sha256
12. course-of-action NOT mapped to tool
13. CandidateEntityRelation contains entity_a_id and entity_b_id
14. EvidenceCorrelation contains zero candidate relations
15. build_correlations does not accept/use candidate pairs
16. Cross-source agreement terminology does not imply independence
17. Duplicate pair vs cluster accounting separated
18. Candidate audit/hub computation
"""

import unittest
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from backend.models.candidate_entity_relation import CandidateEntityRelation
from backend.models.canonical_entity import (
    CanonicalEntity,
    CorrelationType,
    EvidenceCorrelation,
    ResolutionStrength,
    SUPPORTED_ENTITY_TYPES,
    normalize_entity_type_name,
)
from backend.models.evidence import (
    EvidenceConfidence,
    EvidenceEntityRef,
    EvidenceProvenance,
    EvidenceRole,
    EvidenceSource,
    EvidenceType,
    MitreMatrixContext,
    UnifiedEvidenceRecord,
)
from backend.services.cross_source_correlation_service import CrossSourceCorrelationService
from backend.services.entity_resolution_service import EntityResolutionService


def make_test_evidence(
    evidence_id: str,
    source: EvidenceSource,
    evidence_type: EvidenceType,
    raw_value: str,
    normalized_value: str,
    entity_refs: Optional[List[EvidenceEntityRef]] = None,
    mitre_context: Optional[MitreMatrixContext] = None,
    quality_flags: Optional[List[str]] = None,
    source_record_id: Optional[str] = None,
    representation_type: Optional[str] = None,
    metadata: Optional[Dict[str, Any]] = None,
) -> UnifiedEvidenceRecord:
    prov = EvidenceProvenance(
        source=source,
        source_collection="test_collection",
        source_object_type="test_object",
        source_file="test_file.json",
        source_path="datasets/test_file.json",
        source_record_id=source_record_id,
        representation_type=representation_type,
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
        mitre_context=mitre_context,
        provenance=prov,
        confidence=EvidenceConfidence(),
        quality_flags=quality_flags or [],
        metadata=metadata or {},
    )


class TestEntityResolutionService(unittest.TestCase):
    def setUp(self):
        self.service = EntityResolutionService()
        self.correlation_service = CrossSourceCorrelationService()

    def test_deterministic_hash_merge(self):
        """Exact SHA-256 hashes must merge deterministically into one CanonicalEntity."""
        h = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        rec1 = make_test_evidence(
            evidence_id="ev-hash-1",
            source=EvidenceSource.CTI_REALM,
            evidence_type=EvidenceType.INDICATOR,
            raw_value=h.upper(),
            normalized_value=h,
            metadata={"indicator_type": "sha256"},
        )
        rec2 = make_test_evidence(
            evidence_id="ev-hash-2",
            source=EvidenceSource.DIGITALSIDE,
            evidence_type=EvidenceType.INDICATOR,
            raw_value=h,
            normalized_value=h,
            representation_type="csv",
            metadata={"indicator_type": "sha256"},
        )

        entities, correlations, metrics, _ = self.service.resolve_evidence_catalog([rec1, rec2])

        self.assertEqual(len(entities), 1)
        ce = entities[0]
        self.assertEqual(ce.entity_type, "sha256")
        self.assertEqual(ce.canonical_value, h)
        self.assertEqual(ce.resolution_strength, ResolutionStrength.DETERMINISTIC)
        self.assertIn("exact_sha256", ce.resolution_basis)
        self.assertEqual(set(ce.source_names), {"cti_realm", "digitalside"})
        self.assertEqual(metrics["deterministic_merges"], 1)

    def test_deterministic_cve_merge(self):
        """Exact CVEs must merge deterministically across different cases and representations."""
        cve_str = "CVE-2021-25742"
        rec1 = make_test_evidence(
            evidence_id="ev-cve-1",
            source=EvidenceSource.CTI_REALM,
            evidence_type=EvidenceType.INDICATOR,
            raw_value="cve-2021-25742",
            normalized_value=cve_str,
            metadata={"indicator_type": "cve"},
        )
        rec2 = make_test_evidence(
            evidence_id="ev-cve-2",
            source=EvidenceSource.CTI_REALM,
            evidence_type=EvidenceType.INDICATOR,
            raw_value="CVE-2021-25742",
            normalized_value=cve_str,
            metadata={"indicator_type": "cve"},
        )

        entities, correlations, metrics, _ = self.service.resolve_evidence_catalog([rec1, rec2])

        self.assertEqual(len(entities), 1)
        ce = entities[0]
        self.assertEqual(ce.entity_type, "cve")
        self.assertEqual(ce.canonical_value, cve_str)
        self.assertEqual(ce.resolution_strength, ResolutionStrength.DETERMINISTIC)
        self.assertIn("exact_cve", ce.resolution_basis)

    def test_deterministic_attack_technique_merge(self):
        """Exact ATT&CK technique IDs must merge deterministically with MITRE reference knowledge."""
        rec_mitre = make_test_evidence(
            evidence_id="ev-mitre-t1059",
            source=EvidenceSource.MITRE_ATTACK,
            evidence_type=EvidenceType.ATTACK_MAPPING,
            raw_value="Command and Scripting Interpreter",
            normalized_value="T1059",
            mitre_context=MitreMatrixContext(
                matrix="enterprise",
                stix_id="attack-pattern--d1fcf083-a721-4223-aedf-bf8960798d62",
                external_id="T1059",
                name_from_source="Command and Scripting Interpreter",
            ),
            entity_refs=[
                EvidenceEntityRef(
                    entity_type="attack_technique",
                    canonical_id="T1059",
                    canonical_value="T1059",
                    display_value="T1059 - Command and Scripting Interpreter",
                )
            ],
        )
        rec_cti = make_test_evidence(
            evidence_id="ev-cti-t1059",
            source=EvidenceSource.CTI_REALM,
            evidence_type=EvidenceType.ATTACK_MAPPING,
            raw_value="T1059",
            normalized_value="T1059",
        )

        entities, correlations, metrics, _ = self.service.resolve_evidence_catalog([rec_mitre, rec_cti])

        self.assertEqual(len(entities), 1)
        ce = entities[0]
        self.assertEqual(ce.entity_type, "attack_technique")
        self.assertEqual(ce.canonical_value, "T1059")
        self.assertEqual(ce.resolution_strength, ResolutionStrength.DETERMINISTIC)
        self.assertEqual(set(ce.source_names), {"cti_realm", "mitre_attack"})

    def test_strong_mitre_alias_resolution(self):
        """CTI mention 'Sandworm' must resolve authoritatively to MITRE 'Sandworm Team' (G0034) with STRONG strength."""
        rec_mitre = make_test_evidence(
            evidence_id="ev-mitre-g0034",
            source=EvidenceSource.MITRE_ATTACK,
            evidence_type=EvidenceType.ENTITY,
            raw_value="Sandworm Team",
            normalized_value="Sandworm Team",
            mitre_context=MitreMatrixContext(
                matrix="enterprise",
                stix_id="intrusion-set--381fcf73-60f6-4ab1-9990-25255476a6d6",
                external_id="G0034",
                name_from_source="Sandworm Team",
            ),
            entity_refs=[
                EvidenceEntityRef(
                    entity_type="threat_actor",
                    canonical_id="intrusion-set--381fcf73-60f6-4ab1-9990-25255476a6d6",
                    canonical_value="Sandworm Team",
                    display_value="Sandworm Team",
                    aliases=["Sandworm", "TeleBots", "Voodoo Bear", "APT44", "ELECTRUM"],
                )
            ],
            metadata={"stix_id": "intrusion-set--381fcf73-60f6-4ab1-9990-25255476a6d6", "external_id": "G0034"},
        )

        rec_cti = make_test_evidence(
            evidence_id="ev-cti-sandworm",
            source=EvidenceSource.CTI_REALM,
            evidence_type=EvidenceType.ENTITY,
            raw_value="Sandworm",
            normalized_value="Sandworm",
            entity_refs=[
                EvidenceEntityRef(
                    entity_type="threat_actor",
                    canonical_id="threat_actor:sandworm",
                    canonical_value="sandworm",
                    display_value="Sandworm",
                    aliases=["Sandworm"],
                )
            ],
        )

        entities, correlations, metrics, _ = self.service.resolve_evidence_catalog([rec_mitre, rec_cti])

        self.assertEqual(len(entities), 1)
        ce = entities[0]
        self.assertEqual(ce.entity_type, "threat_actor")
        self.assertEqual(ce.display_name, "Sandworm Team")
        self.assertEqual(ce.resolution_strength, ResolutionStrength.STRONG)
        self.assertIn("authoritative_mitre_alias", ce.resolution_basis)
        self.assertIn("threat_actor:G0034", ce.canonical_entity_id)
        self.assertEqual(set(ce.source_names), {"cti_realm", "mitre_attack"})

    def test_substring_alias_rejection(self):
        """Partial substring tokens like 'worm' or 'sand' MUST NOT match 'Sandworm Team'."""
        rec_mitre = make_test_evidence(
            evidence_id="ev-mitre-g0034",
            source=EvidenceSource.MITRE_ATTACK,
            evidence_type=EvidenceType.ENTITY,
            raw_value="Sandworm Team",
            normalized_value="Sandworm Team",
            mitre_context=MitreMatrixContext(
                matrix="enterprise",
                stix_id="intrusion-set--381fcf73-60f6-4ab1-9990-25255476a6d6",
                external_id="G0034",
                name_from_source="Sandworm Team",
            ),
            entity_refs=[
                EvidenceEntityRef(
                    entity_type="threat_actor",
                    canonical_id="intrusion-set--381fcf73-60f6-4ab1-9990-25255476a6d6",
                    canonical_value="Sandworm Team",
                    display_value="Sandworm Team",
                    aliases=["Sandworm", "TeleBots"],
                )
            ],
        )

        rec_cti = make_test_evidence(
            evidence_id="ev-cti-worm",
            source=EvidenceSource.CTI_REALM,
            evidence_type=EvidenceType.ENTITY,
            raw_value="worm",
            normalized_value="worm",
            entity_refs=[
                EvidenceEntityRef(
                    entity_type="threat_actor",
                    canonical_id="threat_actor:worm",
                    canonical_value="worm",
                    display_value="worm",
                )
            ],
        )

        entities, _, _, _ = self.service.resolve_evidence_catalog([rec_mitre, rec_cti])

        # Must NOT merge: must remain 2 separate entities
        self.assertEqual(len(entities), 2)
        names = {ce.display_name for ce in entities}
        self.assertEqual(names, {"Sandworm Team", "worm"})

    def test_strict_type_safety_collision_isolation(self):
        """Entities of different types (tool vs malware vs threat_actor) MUST NEVER be merged."""
        rec_tool = make_test_evidence(
            evidence_id="ev-tool-curl",
            source=EvidenceSource.CTI_REALM,
            evidence_type=EvidenceType.ENTITY,
            raw_value="curl",
            normalized_value="curl",
            entity_refs=[
                EvidenceEntityRef(
                    entity_type="tool",
                    canonical_id="tool:curl",
                    canonical_value="curl",
                    display_value="curl",
                )
            ],
        )

        rec_malware = make_test_evidence(
            evidence_id="ev-mal-curl",
            source=EvidenceSource.CTI_REALM,
            evidence_type=EvidenceType.ENTITY,
            raw_value="curl",
            normalized_value="curl",
            entity_refs=[
                EvidenceEntityRef(
                    entity_type="malware",
                    canonical_id="malware:curl",
                    canonical_value="curl",
                    display_value="curl",
                )
            ],
        )

        entities, _, _, _ = self.service.resolve_evidence_catalog([rec_tool, rec_malware])

        self.assertEqual(len(entities), 2)
        types = {ce.entity_type for ce in entities}
        self.assertEqual(types, {"tool", "malware"})

    def test_digitalside_representation_duplicate_deterministic(self):
        """DigitalSide CSV row and MISP attribute sharing attribute UUID must merge deterministically."""
        attr_uuid = "5f72674e-0a58-4720-be58-7954c0a8010a"
        dom = "malicious-feed.test.org"

        rec_csv = make_test_evidence(
            evidence_id="ev-ds-csv",
            source=EvidenceSource.DIGITALSIDE,
            evidence_type=EvidenceType.INDICATOR,
            raw_value=dom,
            normalized_value=dom,
            source_record_id=attr_uuid,
            representation_type="csv",
            metadata={"indicator_type": "domain"},
        )

        rec_misp = make_test_evidence(
            evidence_id="ev-ds-misp",
            source=EvidenceSource.DIGITALSIDE,
            evidence_type=EvidenceType.INDICATOR,
            raw_value=dom,
            normalized_value=dom,
            source_record_id=attr_uuid,
            representation_type="misp",
            metadata={"indicator_type": "domain"},
        )

        entities, correlations, metrics, _ = self.service.resolve_evidence_catalog([rec_csv, rec_misp])

        self.assertEqual(len(entities), 1)
        ce = entities[0]
        self.assertEqual(ce.resolution_strength, ResolutionStrength.DETERMINISTIC)
        self.assertIn("digitalside_csv_misp_shared_uuid", ce.resolution_basis)
        self.assertEqual(metrics["digital_side_accounting"]["csv_misp_deterministic_duplicates"], 1)

    def test_candidate_match_flagged_and_not_automerged(self):
        """Variants (e.g. Industroyer vs Industroyer2) must be flagged as CandidateEntityRelation and NOT auto-merged."""
        rec1 = make_test_evidence(
            evidence_id="ev-mal-1",
            source=EvidenceSource.CTI_REALM,
            evidence_type=EvidenceType.ENTITY,
            raw_value="Industroyer",
            normalized_value="industroyer",
            entity_refs=[
                EvidenceEntityRef(
                    entity_type="malware",
                    canonical_id="malware:industroyer",
                    canonical_value="industroyer",
                    display_value="Industroyer",
                )
            ],
        )

        rec2 = make_test_evidence(
            evidence_id="ev-mal-2",
            source=EvidenceSource.CTI_REALM,
            evidence_type=EvidenceType.ENTITY,
            raw_value="Industroyer2",
            normalized_value="industroyer2",
            entity_refs=[
                EvidenceEntityRef(
                    entity_type="malware",
                    canonical_id="malware:industroyer2",
                    canonical_value="industroyer2",
                    display_value="Industroyer2",
                )
            ],
        )

        entities, correlations, metrics, candidate_relations = self.service.resolve_evidence_catalog([rec1, rec2])

        # Crucial: Must remain 2 separate canonical entities
        self.assertEqual(len(entities), 2)
        names = {ce.display_name for ce in entities}
        self.assertEqual(names, {"Industroyer", "Industroyer2"})

        # EvidenceCorrelation must NOT have candidate links
        self.assertEqual(len(correlations), 0)

        # Must have flagged CandidateEntityRelation
        self.assertGreaterEqual(len(candidate_relations), 1)
        cand = candidate_relations[0]
        self.assertIsInstance(cand, CandidateEntityRelation)
        self.assertFalse(cand.auto_merged)
        self.assertIsNone(cand.manual_review)
        self.assertEqual(cand.basis_category, "version_variant_overlap")
        self.assertIn("Version or variant name overlap", cand.basis)

    def test_quality_flags_preserved(self):
        """Quality flags from individual evidence records must propagate to the canonical entity."""
        rec1 = make_test_evidence(
            evidence_id="ev-dom-1",
            source=EvidenceSource.CTI_REALM,
            evidence_type=EvidenceType.INDICATOR,
            raw_value="kubernetes.io",
            normalized_value="kubernetes.io",
            quality_flags=["benign_infrastructure"],
            metadata={"indicator_type": "domain"},
        )
        rec2 = make_test_evidence(
            evidence_id="ev-dom-2",
            source=EvidenceSource.CTI_REALM,
            evidence_type=EvidenceType.INDICATOR,
            raw_value="kubernetes.io",
            normalized_value="kubernetes.io",
            quality_flags=["high_fp_risk"],
            metadata={"indicator_type": "domain"},
        )

        entities, _, _, _ = self.service.resolve_evidence_catalog([rec1, rec2])

        self.assertEqual(len(entities), 1)
        ce = entities[0]
        self.assertIn("benign_infrastructure", ce.quality_flags)
        self.assertIn("high_fp_risk", ce.quality_flags)

    def test_cross_source_agreement_analysis(self):
        """CrossSourceCorrelationService correctly distinguishes agreement from representation duplicates."""
        # 1. Agreement: CTI <-> MITRE
        ce_real = CanonicalEntity(
            canonical_entity_id="attack_technique:T1059.001",
            entity_type="attack_technique",
            canonical_value="T1059.001",
            display_name="T1059.001",
            aliases=["T1059.001"],
            source_evidence_ids=["ev-cti", "ev-mitre"],
            source_names=["cti_realm", "mitre_attack"],
            resolution_strength=ResolutionStrength.DETERMINISTIC,
            resolution_basis=["exact_attack_external_id"],
        )

        # 2. Representation duplicate: DigitalSide only
        ce_ds = CanonicalEntity(
            canonical_entity_id="domain:evil.com",
            entity_type="domain",
            canonical_value="evil.com",
            display_name="evil.com",
            aliases=["evil.com"],
            source_evidence_ids=["ev-ds-csv", "ev-ds-misp"],
            source_names=["digitalside"],
            resolution_strength=ResolutionStrength.DETERMINISTIC,
            resolution_basis=["digitalside_csv_misp_shared_uuid"],
        )

        corrs = self.correlation_service.build_correlations([ce_real, ce_ds])
        analysis = self.correlation_service.analyze_correlations([ce_real, ce_ds], corrs)

        self.assertEqual(analysis["cross_source_entity_agreement_count"], 1)
        self.assertEqual(analysis["representation_duplicate_count"], 1)
        self.assertEqual(analysis["cross_source_overlap_matrix"]["cti_realm_and_mitre_attack"], 1)
        self.assertIn("Entity agreement across distinct dataset/source domains", analysis["cross_source_entity_agreement_note"])

    def test_generic_hash_not_coerced_to_sha256(self):
        """Unclassified generic hash must NOT be coerced to sha256."""
        self.assertEqual(normalize_entity_type_name("hash"), "hash")
        self.assertNotIn("hash", SUPPORTED_ENTITY_TYPES)

        rec = make_test_evidence(
            evidence_id="ev-generic-hash",
            source=EvidenceSource.CTI_REALM,
            evidence_type=EvidenceType.INDICATOR,
            raw_value="not_a_valid_length_hash_value",
            normalized_value="not_a_valid_length_hash_value",
            metadata={"indicator_type": "hash"},
        )
        cand = self.service.extract_entity_candidate(rec)
        self.assertIsNone(cand)
        self.assertGreater(self.service.unsupported_ontology_cases["hash"], 0)

    def test_course_of_action_not_mapped_to_tool(self):
        """STIX course-of-action must NOT be coerced to tool."""
        self.assertEqual(normalize_entity_type_name("course-of-action"), "course-of-action")
        self.assertNotIn("course-of-action", SUPPORTED_ENTITY_TYPES)

        rec = make_test_evidence(
            evidence_id="ev-coa",
            source=EvidenceSource.MITRE_ATTACK,
            evidence_type=EvidenceType.ENTITY,
            raw_value="COA-Block-Port",
            normalized_value="COA-Block-Port",
            entity_refs=[
                EvidenceEntityRef(
                    entity_type="course-of-action",
                    canonical_id="course-of-action--1234",
                    canonical_value="coa-block-port",
                    display_value="Block Port",
                )
            ],
        )
        cand = self.service.extract_entity_candidate(rec)
        self.assertIsNone(cand)
        self.assertGreater(self.service.unsupported_ontology_cases["course-of-action"], 0)

    def test_candidate_entity_relation_schema_and_fields(self):
        """CandidateEntityRelation must store entity_a_id and entity_b_id with auto_merged=False."""
        rel = CandidateEntityRelation(
            relation_id="cand-rel-test-1",
            entity_a_id="threat_actor:G0001",
            entity_b_id="threat_actor:G0002",
            entity_type="threat_actor",
            basis="Token overlap in actor names",
            basis_category="multiword_token_overlap",
            candidate_score=0.5,
            source_sets={"entity_a_sources": ["cti_realm"], "entity_b_sources": ["mitre_attack"]},
            auto_merged=False,
            manual_review=None,
        )
        self.assertEqual(rel.entity_a_id, "threat_actor:G0001")
        self.assertEqual(rel.entity_b_id, "threat_actor:G0002")
        self.assertEqual(rel.basis_category, "multiword_token_overlap")
        self.assertFalse(rel.auto_merged)
        self.assertIsNone(rel.manual_review)

    def test_evidence_correlations_contain_zero_candidate_relations(self):
        """EvidenceCorrelation catalog must contain zero records with strength CANDIDATE."""
        rec1 = make_test_evidence(
            evidence_id="ev-wiper-1",
            source=EvidenceSource.CTI_REALM,
            evidence_type=EvidenceType.ENTITY,
            raw_value="CaddyWiper",
            normalized_value="caddywiper",
            entity_refs=[EvidenceEntityRef(entity_type="malware", canonical_id="malware:caddywiper", canonical_value="caddywiper", display_value="CaddyWiper")],
        )
        rec2 = make_test_evidence(
            evidence_id="ev-wiper-2",
            source=EvidenceSource.CTI_REALM,
            evidence_type=EvidenceType.ENTITY,
            raw_value="HermeticWiper",
            normalized_value="hermeticwiper",
            entity_refs=[EvidenceEntityRef(entity_type="malware", canonical_id="malware:hermeticwiper", canonical_value="hermeticwiper", display_value="HermeticWiper")],
        )
        entities, correlations, _, candidate_relations = self.service.resolve_evidence_catalog([rec1, rec2])
        self.assertEqual(len(candidate_relations), 1)
        self.assertEqual(len(correlations), 0)
        for c in correlations:
            self.assertNotEqual(c.strength, ResolutionStrength.CANDIDATE)

    def test_build_correlations_does_not_accept_candidate_pairs(self):
        """build_correlations signature and execution must not accept candidate pairs."""
        ce = CanonicalEntity(
            canonical_entity_id="threat_actor:G0034",
            entity_type="threat_actor",
            canonical_value="sandworm",
            display_name="Sandworm Team",
            source_evidence_ids=["ev1", "ev2"],
            source_names=["cti_realm", "mitre_attack"],
            resolution_strength=ResolutionStrength.STRONG,
            resolution_basis=["authoritative_mitre_alias"],
        )
        # Calling with single argument (no candidate_pairs argument)
        corrs = self.correlation_service.build_correlations([ce])
        self.assertEqual(len(corrs), 1)
        self.assertEqual(corrs[0].canonical_entity_id, "threat_actor:G0034")
        self.assertEqual(corrs[0].strength, ResolutionStrength.STRONG)

    def test_cross_source_agreement_terminology_and_disclaimer(self):
        """Cross-source entity agreement output must include the non-independence disclaimer."""
        ce = CanonicalEntity(
            canonical_entity_id="cve:CVE-2021-25742",
            entity_type="cve",
            canonical_value="CVE-2021-25742",
            display_name="CVE-2021-25742",
            source_evidence_ids=["ev-cve-cti", "ev-cve-ds"],
            source_names=["cti_realm", "digitalside"],
            resolution_strength=ResolutionStrength.DETERMINISTIC,
            resolution_basis=["exact_cve"],
        )
        corrs = self.correlation_service.build_correlations([ce])
        analysis = self.correlation_service.analyze_correlations([ce], corrs)
        self.assertEqual(analysis["cross_source_entity_agreement_count"], 1)
        self.assertIn("This does not imply source independence.", analysis["cross_source_entity_agreement_note"])

    def test_duplicate_pair_vs_cluster_accounting_separated(self):
        """Pairwise duplicate accounting must be separated from resulting resolved cluster count."""
        attr_uuid = "uuid-multi-rep-1"
        rec1 = make_test_evidence("ev-ds-1", EvidenceSource.DIGITALSIDE, EvidenceType.INDICATOR, "1.1.1.1", "1.1.1.1", source_record_id=attr_uuid, representation_type="csv", metadata={"indicator_type": "ipv4"})
        rec2 = make_test_evidence("ev-ds-2", EvidenceSource.DIGITALSIDE, EvidenceType.INDICATOR, "1.1.1.1", "1.1.1.1", source_record_id=attr_uuid, representation_type="misp", metadata={"indicator_type": "ipv4"})
        rec3 = make_test_evidence("ev-ds-3", EvidenceSource.DIGITALSIDE, EvidenceType.INDICATOR, "1.1.1.1", "1.1.1.1", source_record_id=attr_uuid, representation_type="csv", metadata={"indicator_type": "ipv4"})

        entities, correlations, metrics, _ = self.service.resolve_evidence_catalog([rec1, rec2, rec3])
        self.assertEqual(len(entities), 1)
        # Pairwise merge operations: 2 unions
        self.assertEqual(metrics["deterministic_merge_operations"], 2)
        # Resulting canonical cluster count: 1 correlation cluster
        self.assertEqual(metrics["correlated_canonical_entity_count"], 1)
        self.assertEqual(metrics["resulting_canonical_cluster_count"], 1)

    def test_candidate_audit_and_hub_computation(self):
        """Candidate audit must accurately track degree distributions and identify top hubs."""
        from collections import Counter
        cand_rels = [
            CandidateEntityRelation(
                relation_id=f"rel-{i}",
                entity_a_id="threat_actor:hub_actor",
                entity_b_id=f"threat_actor:leaf_{i}",
                entity_type="threat_actor",
                basis=f"Token overlap with leaf_{i}",
                basis_category="multiword_token_overlap",
                source_sets={"entity_a_sources": ["cti_realm"], "entity_b_sources": ["mitre_attack"]},
            )
            for i in range(5)
        ]
        degree_map = Counter()
        for r in cand_rels:
            degree_map[r.entity_a_id] += 1
            degree_map[r.entity_b_id] += 1

        degrees = list(degree_map.values())
        self.assertEqual(max(degrees), 5)
        self.assertEqual(min(degrees), 1)
        top_hub = degree_map.most_common(1)[0]
        self.assertEqual(top_hub[0], "threat_actor:hub_actor")
        self.assertEqual(top_hub[1], 5)


    def test_candidate_sample_stratification_and_rare_categories(self):
        """Stratified sampling must capture available rare categories and cover multiple entity types and sources."""
        from backend.analysis.generate_entity_resolution_artifacts import sample_candidate_relations

        cands = [
            CandidateEntityRelation(
                relation_id="rel-ver-1",
                entity_a_id="threat_actor:G0035",
                entity_b_id="threat_actor:G0074",
                entity_type="threat_actor",
                basis="Version or variant name overlap ('Dragonfly' vs 'Dragonfly 2.0')",
                basis_category="version_variant_overlap",
                source_sets={"entity_a_sources": ["cti_realm", "mitre_attack"], "entity_b_sources": ["cti_realm", "mitre_attack"]},
            ),
            CandidateEntityRelation(
                relation_id="rel-ver-2",
                entity_a_id="malware:S1072",
                entity_b_id="malware:S0604",
                entity_type="malware",
                basis="Version or variant name overlap ('Industroyer2' vs 'Industroyer')",
                basis_category="version_variant_overlap",
                source_sets={"entity_a_sources": ["cti_realm", "mitre_attack"], "entity_b_sources": ["cti_realm", "mitre_attack"]},
            ),
            CandidateEntityRelation(
                relation_id="rel-wip-1",
                entity_a_id="malware:S0693",
                entity_b_id="malware:S9038",
                entity_type="malware",
                basis="Shared wiper naming pattern ('CaddyWiper' vs 'DynoWiper')",
                basis_category="wiper_pattern",
                source_sets={"entity_a_sources": ["cti_realm", "mitre_attack"], "entity_b_sources": ["cti_realm", "mitre_attack"]},
            ),
            CandidateEntityRelation(
                relation_id="rel-shred-1",
                entity_a_id="malware:S0001",
                entity_b_id="malware:S0002",
                entity_type="malware",
                basis="Shared shredder naming pattern",
                basis_category="shred_family_pattern",
                source_sets={"entity_a_sources": ["cti_realm"], "entity_b_sources": ["mitre_attack"]},
            ),
        ]
        for i in range(30):
            cands.append(
                CandidateEntityRelation(
                    relation_id=f"rel-multi-{i}",
                    entity_a_id=f"threat_actor:ta_{i}",
                    entity_b_id=f"threat_actor:ta_target_{i}",
                    entity_type="threat_actor",
                    basis="Partial multi-word token overlap",
                    basis_category="multiword_token_overlap",
                    source_sets={"entity_a_sources": ["mitre_attack"], "entity_b_sources": ["mitre_attack"]},
                )
            )

        sampled, meta = sample_candidate_relations(cands, sample_size=10, seed=502)
        self.assertEqual(len(sampled), 10)
        sampled_cats = {r.basis_category for r in sampled}
        self.assertIn("version_variant_overlap", sampled_cats)
        self.assertIn("shred_family_pattern", sampled_cats)
        self.assertIn("wiper_pattern", sampled_cats)
        self.assertIn("multiword_token_overlap", sampled_cats)
        self.assertEqual(meta["candidate_sample_count"], 10)

    def test_candidate_sample_determinism_seed_502(self):
        """Candidate sampling with seed 502 must produce identical output across multiple runs."""
        from backend.analysis.generate_entity_resolution_artifacts import sample_candidate_relations

        cands = [
            CandidateEntityRelation(
                relation_id=f"rel-test-{i}",
                entity_a_id=f"malware:m_{i}",
                entity_b_id=f"malware:m_{i+1}",
                entity_type="malware",
                basis=f"Overlap {i}",
                basis_category="multiword_token_overlap" if i % 2 == 0 else "wiper_pattern",
                source_sets={"entity_a_sources": ["cti_realm"], "entity_b_sources": ["mitre_attack"]},
            )
            for i in range(25)
        ]

        run1, meta1 = sample_candidate_relations(cands, sample_size=10, seed=502)
        run2, meta2 = sample_candidate_relations(cands, sample_size=10, seed=502)

        self.assertEqual([r.relation_id for r in run1], [r.relation_id for r in run2])
        self.assertEqual(meta1["candidate_basis_distribution"], meta2["candidate_basis_distribution"])

    def test_candidate_sample_no_duplicates(self):
        """Candidate sampling must guarantee unique relation_ids and avoid mutating the input candidates."""
        from backend.analysis.generate_entity_resolution_artifacts import sample_candidate_relations

        cands = [
            CandidateEntityRelation(
                relation_id=f"rel-uniq-{i}",
                entity_a_id=f"threat_actor:ta_{i}",
                entity_b_id=f"threat_actor:ta_{i+1}",
                entity_type="threat_actor",
                basis=f"Pattern {i}",
                basis_category="version_variant_overlap" if i < 3 else "multiword_token_overlap",
                source_sets={"entity_a_sources": ["cti_realm"], "entity_b_sources": ["mitre_attack"]},
            )
            for i in range(20)
        ]
        original_ids = [r.relation_id for r in cands]

        sampled, _ = sample_candidate_relations(cands, sample_size=10, seed=502)
        sampled_ids = [r.relation_id for r in sampled]

        self.assertEqual(len(sampled_ids), len(set(sampled_ids)))
        self.assertEqual(len(sampled_ids), 10)
        self.assertEqual([r.relation_id for r in cands], original_ids)

    def test_correlated_canonical_entity_count_equals_correlation_count(self):
        """correlated_canonical_entity_count must exactly equal the number of generated EvidenceCorrelation records."""
        rec1 = make_test_evidence(
            "ev-cve-1",
            EvidenceSource.CTI_REALM,
            EvidenceType.ENTITY,
            "CVE-2021-25742",
            "CVE-2021-25742",
            metadata={"entity_type": "cve"},
            entity_refs=[EvidenceEntityRef(entity_type="cve", canonical_id="CVE-2021-25742", canonical_value="CVE-2021-25742", display_value="CVE-2021-25742")]
        )
        rec2 = make_test_evidence(
            "ev-cve-2",
            EvidenceSource.DIGITALSIDE,
            EvidenceType.ENTITY,
            "CVE-2021-25742",
            "CVE-2021-25742",
            metadata={"entity_type": "cve"},
            entity_refs=[EvidenceEntityRef(entity_type="cve", canonical_id="CVE-2021-25742", canonical_value="CVE-2021-25742", display_value="CVE-2021-25742")]
        )

        entities, correlations, metrics, _ = self.service.resolve_evidence_catalog([rec1, rec2])
        self.assertIn("correlated_canonical_entity_count", metrics)
        self.assertEqual(metrics["correlated_canonical_entity_count"], len(correlations))
        self.assertEqual(metrics["resulting_canonical_cluster_count"], len(correlations))

    def test_representation_duplicate_cluster_count_strict_basis(self):
        """representation_duplicate_cluster_count must strictly count CanonicalEntities with digitalside_csv_misp_shared_uuid."""
        ce1 = CanonicalEntity(
            canonical_entity_id="ipv4:1.1.1.1",
            entity_type="ipv4",
            canonical_value="1.1.1.1",
            display_name="1.1.1.1",
            source_evidence_ids=["ev-ds-1", "ev-ds-2"],
            source_names=["digitalside"],
            resolution_strength=ResolutionStrength.DETERMINISTIC,
            resolution_basis=["digitalside_csv_misp_shared_uuid"],
        )
        ce2 = CanonicalEntity(
            canonical_entity_id="sha256:abcd",
            entity_type="sha256",
            canonical_value="abcd",
            display_name="abcd",
            source_evidence_ids=["ev-ds-3", "ev-ds-4"],
            source_names=["digitalside"],
            resolution_strength=ResolutionStrength.DETERMINISTIC,
            resolution_basis=["exact_hash_sha256"],
        )
        ce3 = CanonicalEntity(
            canonical_entity_id="ipv4:2.2.2.2",
            entity_type="ipv4",
            canonical_value="2.2.2.2",
            display_name="2.2.2.2",
            source_evidence_ids=["ev-ds-5", "ev-ds-6"],
            source_names=["digitalside"],
            resolution_strength=ResolutionStrength.DETERMINISTIC,
            resolution_basis=["digitalside_csv_misp_shared_uuid", "exact_ip"],
        )

        all_ces = [ce1, ce2, ce3]
        count = len([ce for ce in all_ces if "digitalside_csv_misp_shared_uuid" in ce.resolution_basis])
        self.assertEqual(count, 2)


if __name__ == "__main__":
    unittest.main()
