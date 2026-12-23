"""Deterministic Structured Evidence Extractor.

Extracts UnifiedEvidenceRecord and EvidenceRelationship instances from structured sources:
- MITRE ATT&CK STIX 2.1 (Role: REFERENCE_KNOWLEDGE)
- DigitalSide OSINT feeds (Role: OBSERVATION)
- CTI-REALM Benchmark (Role: BENCHMARK_GROUND_TRUTH)

Guarantees:
- Strictly deterministic; no LLM, embedding, or fuzzy matching.
- Only creates EvidenceRelationship when formal structured relationships exist (SOURCE_STRUCTURED).
- Normalization failures are never dropped; preserved with quality_flags=['normalization_failed'].
- MITRE matrix context and raw terminology (e.g. TA0005 'Stealth') preserved without alteration.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from backend.adapters.base_adapter import RawSourceRecord
from backend.extractors.base_extractor import (
    BaseEvidenceExtractor,
    ExtractionResult,
    SkippedExtraction,
)
from backend.models.evidence import (
    DedupStrength,
    EvidenceConfidence,
    EvidenceEntityRef,
    EvidenceProvenance,
    EvidenceRelationship,
    EvidenceRole,
    EvidenceSource,
    EvidenceType,
    MitreMatrixContext,
    RelationProvenanceType,
    UnifiedEvidenceRecord,
    generate_deterministic_evidence_id,
    generate_deterministic_relationship_id,
)
from backend.services.normalization_service import NormalizationService


class StructuredEvidenceExtractor(BaseEvidenceExtractor):
    """Deterministic extractor for structured threat intelligence sources."""

    def __init__(self):
        self.norm = NormalizationService()

    def extract(self, record: RawSourceRecord) -> ExtractionResult:
        result = ExtractionResult(total_records_processed=1)

        if record.source == EvidenceSource.MITRE_ATTACK:
            self._extract_mitre(record, result)
        elif record.source == EvidenceSource.DIGITALSIDE:
            self._extract_digitalside(record, result)
        elif record.source == EvidenceSource.CTI_REALM and record.source_collection == "cti_realm_benchmark":
            self._extract_cti_benchmark(record, result)
        else:
            result.skipped_items.append(
                SkippedExtraction(
                    source_record_id=record.source_record_id,
                    source_collection=record.source_collection,
                    source_object_type=record.source_object_type,
                    item_value=record.source_object_type,
                    reason="unsupported_structured_source_collection",
                )
            )

        return result

    # =========================================================================
    # MITRE ATT&CK EXTRACTION
    # =========================================================================

    def _extract_mitre(self, record: RawSourceRecord, result: ExtractionResult) -> None:
        obj_type = record.source_object_type
        meta = record.metadata
        name = meta.get("name") or record.source_record_id or "unnamed"
        external_id = meta.get("external_id")
        raw_obj = record.raw_record

        # Build MitreMatrixContext
        mitre_context = MitreMatrixContext(
            matrix="enterprise",
            stix_id=record.source_record_id or "unknown",
            external_id=external_id,
            name_from_source=name,
            x_mitre_version=meta.get("x_mitre_version"),
            x_mitre_attack_spec_version=meta.get("x_mitre_attack_spec_version"),
            spec_version=meta.get("spec_version", "2.1"),
            modified=meta.get("modified"),
            revoked=meta.get("revoked", False),
            deprecated=meta.get("deprecated", False),
            raw_source_name=meta.get("raw_source_name"),
            source_revision=record.source_revision,
            retrieved_at=meta.get("created"),
        )

        # 1. Relationship objects
        if obj_type == "relationship":
            source_ref = meta.get("source_ref")
            target_ref = meta.get("target_ref")
            rel_type = meta.get("relationship_type", "related-to")

            if source_ref and target_ref:
                rel_id = generate_deterministic_relationship_id(
                    source_entity_id=source_ref,
                    relation=rel_type,
                    target_entity_id=target_ref,
                    provenance_type=RelationProvenanceType.SOURCE_STRUCTURED,
                    evidence_ids=[],
                )
                prov = self.build_provenance_from_raw(
                    record=record,
                    source_field="relationship_type",
                    original_value=rel_type,
                )
                relationship = EvidenceRelationship(
                    relationship_id=rel_id,
                    source_entity_id=source_ref,
                    relation=rel_type,
                    target_entity_id=target_ref,
                    relation_provenance_type=RelationProvenanceType.SOURCE_STRUCTURED,
                    evidence_ids=[],
                    provenance=prov,
                    confidence=EvidenceConfidence(),
                    metadata={
                        "stix_id": record.source_record_id,
                        "description": raw_obj.get("description", "")[:150],
                    },
                )
                result.relationships.append(relationship)
                result.stats["relationships_produced"] = result.stats.get("relationships_produced", 0) + 1
            return

        # 2. Entity / Mapping STIX objects
        entity_refs: List[EvidenceEntityRef] = []
        evidence_type = EvidenceType.ENTITY

        if obj_type == "attack-pattern":
            evidence_type = EvidenceType.ATTACK_MAPPING
            canonical_tech_id = external_id or record.source_record_id or name
            entity_refs.append(
                EvidenceEntityRef(
                    entity_type="attack_technique",
                    canonical_id=canonical_tech_id,
                    canonical_value=name,
                    display_value=f"{canonical_tech_id} - {name}" if external_id else name,
                    aliases=meta.get("aliases", []),
                )
            )
        elif obj_type == "x-mitre-tactic":
            canonical_tac_id = external_id or meta.get("x_mitre_shortname") or name
            entity_refs.append(
                EvidenceEntityRef(
                    entity_type="tactic",
                    canonical_id=canonical_tac_id,
                    canonical_value=name,
                    display_value=f"{canonical_tac_id} - {name}" if external_id else name,
                    aliases=meta.get("aliases", []),
                )
            )
        elif obj_type in ("intrusion-set", "malware", "tool", "campaign"):
            norm_name = self.norm.normalize_entity_text(name)
            e_type = "threat_actor" if obj_type == "intrusion-set" else obj_type
            entity_refs.append(
                EvidenceEntityRef(
                    entity_type=e_type,
                    canonical_id=f"{e_type}:{norm_name}",
                    canonical_value=norm_name,
                    display_value=name,
                    aliases=meta.get("aliases", []),
                )
            )
        elif obj_type in ("x-mitre-detection-strategy", "x-mitre-analytic"):
            evidence_type = EvidenceType.DETECTION
        elif obj_type in ("x-mitre-data-source", "x-mitre-data-component"):
            evidence_type = EvidenceType.TELEMETRY

        evidence_id = generate_deterministic_evidence_id(
            source=EvidenceSource.MITRE_ATTACK,
            source_collection=record.source_collection,
            source_record_id=record.source_record_id,
            source_field="name",
            span=None,
            raw_value=name,
        )
        prov = self.build_provenance_from_raw(
            record=record,
            source_field="name",
            original_value=name,
        )
        quality_flags = ["authoritative_reference_taxonomy"]
        if meta.get("revoked"):
            quality_flags.append("revoked")
        if meta.get("deprecated"):
            quality_flags.append("deprecated")

        rec = UnifiedEvidenceRecord(
            evidence_id=evidence_id,
            evidence_role=EvidenceRole.REFERENCE_KNOWLEDGE,
            evidence_type=evidence_type,
            source=EvidenceSource.MITRE_ATTACK,
            raw_value=name,
            normalized_value=external_id or name,
            context=record.raw_text[:200] if record.raw_text else "",
            entity_refs=entity_refs,
            provenance=prov,
            confidence=EvidenceConfidence(),
            mitre_context=mitre_context,
            quality_flags=quality_flags,
            metadata={
                "stix_type": obj_type,
                "platforms": raw_obj.get("x_mitre_platforms", []),
            },
        )
        result.evidence_records.append(rec)
        result.stats["evidence_produced"] = result.stats.get("evidence_produced", 0) + 1

    # =========================================================================
    # DIGITALSIDE EXTRACTION
    # =========================================================================

    def _extract_digitalside(self, record: RawSourceRecord, result: ExtractionResult) -> None:
        obj_type = record.source_object_type
        meta = record.metadata
        rep_type = meta.get("representation_type", "csv")

        # 1. STIX 2.1 Relationship
        if obj_type == "stix2_relationship":
            source_ref = meta.get("source_ref")
            target_ref = meta.get("target_ref")
            rel_type = meta.get("relationship_type", "indicates")
            if source_ref and target_ref:
                rel_id = generate_deterministic_relationship_id(
                    source_entity_id=source_ref,
                    relation=rel_type,
                    target_entity_id=target_ref,
                    provenance_type=RelationProvenanceType.SOURCE_STRUCTURED,
                    evidence_ids=[],
                )
                prov = self.build_provenance_from_raw(
                    record=record,
                    source_field="relationship_type",
                    original_value=rel_type,
                    representation_type="stix2",
                )
                relationship = EvidenceRelationship(
                    relationship_id=rel_id,
                    source_entity_id=source_ref,
                    relation=rel_type,
                    target_entity_id=target_ref,
                    relation_provenance_type=RelationProvenanceType.SOURCE_STRUCTURED,
                    evidence_ids=[],
                    provenance=prov,
                    confidence=EvidenceConfidence(),
                    metadata={"representation_type": "stix2"},
                )
                result.relationships.append(relationship)
                result.stats["relationships_produced"] = result.stats.get("relationships_produced", 0) + 1
            return

        # 2. Extract Indicators and Entities
        raw_val = None
        ioc_type = None

        if obj_type in ("csv_attribute", "misp_attribute", "misp_object_attribute"):
            raw_val = record.raw_record.get("value")
            ioc_type = record.raw_record.get("type", "other")
        elif obj_type == "stix2_indicator":
            pattern = meta.get("pattern", "")
            raw_val, ioc_type = self._parse_stix_pattern(pattern)
            if not raw_val:
                result.skipped_items.append(
                    SkippedExtraction(
                        source_record_id=record.source_record_id,
                        source_collection=record.source_collection,
                        source_object_type=obj_type,
                        item_value=pattern,
                        reason="unsupported_or_empty_stix_pattern",
                    )
                )
                return
        elif obj_type == "misp_event":
            # Event container record
            raw_val = meta.get("info")
            evidence_id = generate_deterministic_evidence_id(
                source=EvidenceSource.DIGITALSIDE,
                source_collection=record.source_collection,
                source_record_id=record.source_record_id,
                source_field="info",
                span=None,
                raw_value=raw_val,
            )
            prov = self.build_provenance_from_raw(
                record=record,
                source_field="info",
                original_value=raw_val,
                dedup_group_id=f"misp_event_{record.source_record_id}",
                dedup_strength=DedupStrength.DETERMINISTIC,
                representation_type=rep_type,
            )
            rec = UnifiedEvidenceRecord(
                evidence_id=evidence_id,
                evidence_role=EvidenceRole.OBSERVATION,
                evidence_type=EvidenceType.SOURCE_CONTEXT,
                source=EvidenceSource.DIGITALSIDE,
                raw_value=raw_val,
                normalized_value=raw_val,
                context=raw_val or "",
                provenance=prov,
                confidence=EvidenceConfidence(),
                metadata=meta,
            )
            result.evidence_records.append(rec)
            result.stats["evidence_produced"] = result.stats.get("evidence_produced", 0) + 1
            return
        elif obj_type in ("stix2_malware", "stix2_file", "misp_object"):
            raw_val = meta.get("name") or record.source_record_id
            ioc_type = "entity"

        if not raw_val:
            result.skipped_items.append(
                SkippedExtraction(
                    source_record_id=record.source_record_id,
                    source_collection=record.source_collection,
                    source_object_type=obj_type,
                    item_value=str(record.raw_record),
                    reason="missing_raw_value",
                )
            )
            return

        # Temporal context records (non-indicators, preserve context/provenance without domain false positives)
        if ioc_type in ("datetime", "date", "time", "timestamp"):
            evidence_id = generate_deterministic_evidence_id(
                source=EvidenceSource.DIGITALSIDE,
                source_collection=record.source_collection,
                source_record_id=record.source_record_id,
                source_field="value" if "value" in str(meta) else "datetime",
                span=None,
                raw_value=raw_val,
            )
            prov = self.build_provenance_from_raw(
                record=record,
                source_field="value" if "value" in str(meta) else "datetime",
                original_value=raw_val,
                representation_type=rep_type,
            )
            rec = UnifiedEvidenceRecord(
                evidence_id=evidence_id,
                evidence_role=EvidenceRole.OBSERVATION,
                evidence_type=EvidenceType.SOURCE_CONTEXT,
                source=EvidenceSource.DIGITALSIDE,
                raw_value=raw_val,
                normalized_value=str(raw_val).strip(),
                context=f"DigitalSide temporal metadata ({rep_type}) type={ioc_type}",
                entity_refs=[],
                provenance=prov,
                confidence=EvidenceConfidence(),
                metadata={
                    "ioc_type": ioc_type,
                    "indicator_type": ioc_type,
                    "is_indicator": False,
                    "representation_type": rep_type,
                    "parent_event_uuid": meta.get("parent_event_uuid") or meta.get("event_uuid"),
                    "attribute_uuid": meta.get("attribute_uuid") or record.source_record_id,
                },
            )
            result.evidence_records.append(rec)
            result.stats["evidence_produced"] = result.stats.get("evidence_produced", 0) + 1
            return

        # Filename observation records (non-indicators, preserve observation/provenance without domain false positives)
        if ioc_type in ("filename", "attachment", "file"):
            evidence_id = generate_deterministic_evidence_id(
                source=EvidenceSource.DIGITALSIDE,
                source_collection=record.source_collection,
                source_record_id=record.source_record_id,
                source_field="value" if "value" in str(meta) else "filename",
                span=None,
                raw_value=raw_val,
            )
            prov = self.build_provenance_from_raw(
                record=record,
                source_field="value" if "value" in str(meta) else "filename",
                original_value=raw_val,
                representation_type=rep_type,
            )
            rec = UnifiedEvidenceRecord(
                evidence_id=evidence_id,
                evidence_role=EvidenceRole.OBSERVATION,
                evidence_type=EvidenceType.OBSERVATION,
                source=EvidenceSource.DIGITALSIDE,
                raw_value=raw_val,
                normalized_value=str(raw_val).strip(),
                context=f"DigitalSide file observation ({rep_type}) type={ioc_type}",
                entity_refs=[],
                provenance=prov,
                confidence=EvidenceConfidence(),
                metadata={
                    "ioc_type": ioc_type,
                    "indicator_type": "filename",
                    "is_indicator": False,
                    "representation_type": rep_type,
                    "parent_event_uuid": meta.get("parent_event_uuid") or meta.get("event_uuid"),
                    "attribute_uuid": meta.get("attribute_uuid") or record.source_record_id,
                },
            )
            result.evidence_records.append(rec)
            result.stats["evidence_produced"] = result.stats.get("evidence_produced", 0) + 1
            return

        # Normalization with non-lossy error handling
        normalized_val, norm_failed, err_msg = self._normalize_indicator(raw_val, ioc_type)
        quality_flags = []
        if norm_failed:
            quality_flags.append("normalization_failed")
            result.stats["normalization_failures"] = result.stats.get("normalization_failures", 0) + 1
            result.skipped_items.append(
                SkippedExtraction(
                    source_record_id=record.source_record_id,
                    source_collection=record.source_collection,
                    source_object_type=obj_type,
                    item_value=raw_val,
                    reason=f"normalization_failed: {err_msg}",
                    raw_context=f"type={ioc_type}",
                )
            )

        # Entity References
        entity_refs: List[EvidenceEntityRef] = []
        evidence_type = EvidenceType.INDICATOR
        if not norm_failed and normalized_val:
            canonical_ref = self._create_indicator_entity_ref(normalized_val, ioc_type)
            if canonical_ref:
                entity_refs.append(canonical_ref)
        elif ioc_type == "entity":
            evidence_type = EvidenceType.ENTITY

        evidence_id = generate_deterministic_evidence_id(
            source=EvidenceSource.DIGITALSIDE,
            source_collection=record.source_collection,
            source_record_id=record.source_record_id,
            source_field="value" if "value" in str(meta) else "pattern",
            span=None,
            raw_value=raw_val,
        )
        prov = self.build_provenance_from_raw(
            record=record,
            source_field="value" if "value" in str(meta) else "pattern",
            original_value=raw_val,
            representation_type=rep_type,
        )

        rec = UnifiedEvidenceRecord(
            evidence_id=evidence_id,
            evidence_role=EvidenceRole.OBSERVATION,
            evidence_type=evidence_type,
            source=EvidenceSource.DIGITALSIDE,
            raw_value=raw_val,
            normalized_value=normalized_val,
            context=f"DigitalSide OSINT ({rep_type}) type={ioc_type}",
            entity_refs=entity_refs,
            provenance=prov,
            confidence=EvidenceConfidence(),
            quality_flags=quality_flags,
            metadata={
                "ioc_type": ioc_type,
                "indicator_type": ioc_type,
                "representation_type": rep_type,
                "parent_event_uuid": meta.get("parent_event_uuid") or meta.get("event_uuid"),
                "attribute_uuid": meta.get("attribute_uuid") or record.source_record_id,
                "normalization_error": err_msg if norm_failed else None,
            },
        )
        result.evidence_records.append(rec)
        result.stats["evidence_produced"] = result.stats.get("evidence_produced", 0) + 1

    def _parse_stix_pattern(self, pattern: str) -> Tuple[Optional[str], Optional[str]]:
        """Extract value and indicator type from STIX 2.1 pattern."""
        # e.g. [file:hashes.'MD5' = 'ca93506ec6906b5f283b176d252e7be3']
        m_md5 = re.search(r"file:hashes\.'MD5'\s*=\s*'([0-9a-fA-F]{32})'", pattern)
        if m_md5:
            return m_md5.group(1), "md5"
        m_sha1 = re.search(r"file:hashes\.'SHA-1'\s*=\s*'([0-9a-fA-F]{40})'", pattern)
        if m_sha1:
            return m_sha1.group(1), "sha1"
        m_sha256 = re.search(r"file:hashes\.'SHA-256'\s*=\s*'([0-9a-fA-F]{64})'", pattern)
        if m_sha256:
            return m_sha256.group(1), "sha256"
        m_url = re.search(r"url:value\s*=\s*'([^']+)'", pattern)
        if m_url:
            return m_url.group(1), "url"
        m_ip = re.search(r"ipv4-addr:value\s*=\s*'([^']+)'", pattern)
        if m_ip:
            val = m_ip.group(1).split("/")[0]  # strip CIDR e.g. /32
            return val, "ip-dst"
        m_domain = re.search(r"domain-name:value\s*=\s*'([^']+)'", pattern)
        if m_domain:
            return m_domain.group(1), "domain"
        return None, None

    def _normalize_indicator(self, val: str, ioc_type: Optional[str]) -> Tuple[Optional[str], bool, Optional[str]]:
        """Normalize indicator value using NormalizationService, returning (norm_val, failed, error_msg)."""
        val_str = str(val).strip()
        t = (ioc_type or "").lower()
        try:
            if t in ("ip-dst", "ip-src", "ipv4"):
                return self.norm.normalize_ipv4(val_str), False, None
            elif t in ("domain", "hostname"):
                return self.norm.normalize_domain(val_str), False, None
            elif t in ("url", "uri"):
                return self.norm.normalize_url(val_str), False, None
            elif t in ("md5", "sha1", "sha256"):
                return self.norm.normalize_hash(val_str), False, None
            else:
                return val_str, False, None
        except Exception as e:
            return None, True, str(e)

    def _create_indicator_entity_ref(self, norm_val: str, ioc_type: Optional[str]) -> Optional[EvidenceEntityRef]:
        """Create canonical entity reference for standardized indicators."""
        t = (ioc_type or "").lower()
        if t in ("ip-dst", "ip-src", "ipv4"):
            return EvidenceEntityRef(
                entity_type="ipv4",
                canonical_id=f"ipv4:{norm_val}",
                canonical_value=norm_val,
                display_value=norm_val,
            )
        elif t in ("domain", "hostname"):
            return EvidenceEntityRef(
                entity_type="domain",
                canonical_id=f"domain:{norm_val}",
                canonical_value=norm_val,
                display_value=norm_val,
            )
        elif t in ("url", "uri"):
            return EvidenceEntityRef(
                entity_type="url",
                canonical_id=f"url:{norm_val}",
                canonical_value=norm_val,
                display_value=norm_val,
            )
        elif t in ("md5", "sha1", "sha256"):
            return EvidenceEntityRef(
                entity_type=t,
                canonical_id=f"hash:{t}:{norm_val}",
                canonical_value=norm_val,
                display_value=norm_val,
            )
        return None

    # =========================================================================
    # CTI BENCHMARK EXTRACTION
    # =========================================================================

    def _extract_cti_benchmark(self, record: RawSourceRecord, result: ExtractionResult) -> None:
        obj_type = record.source_object_type
        meta = record.metadata

        # 1. Benchmark Sample Scenarios
        if obj_type == "benchmark_sample":
            sample_id = record.source_record_id or "unknown"
            gt = meta.get("ground_truth", {})
            techniques = gt.get("mitre_techniques", [])
            data_sources = gt.get("data_sources", [])
            ref_queries = meta.get("reference_queries", {})
            ans_desc = meta.get("detection_description", "")

            # MITRE Technique Ground Truth
            for tech in techniques:
                tech_norm = tech.upper().strip()
                evidence_id = generate_deterministic_evidence_id(
                    source=EvidenceSource.CTI_REALM,
                    source_collection=record.source_collection,
                    source_record_id=sample_id,
                    source_field="ground_truth.mitre_techniques",
                    span=None,
                    raw_value=tech,
                )
                prov = self.build_provenance_from_raw(
                    record=record,
                    source_field="ground_truth.mitre_techniques",
                    original_value=tech,
                )
                rec = UnifiedEvidenceRecord(
                    evidence_id=evidence_id,
                    evidence_role=EvidenceRole.BENCHMARK_GROUND_TRUTH,
                    evidence_type=EvidenceType.ATTACK_MAPPING,
                    source=EvidenceSource.CTI_REALM,
                    raw_value=tech,
                    normalized_value=tech_norm,
                    context=f"Simulation scenario: {meta.get('simulation')}",
                    entity_refs=[
                        EvidenceEntityRef(
                            entity_type="attack_technique",
                            canonical_id=tech_norm,
                            canonical_value=tech_norm,
                            display_value=f"ATT&CK {tech_norm}",
                        )
                    ],
                    provenance=prov,
                    confidence=EvidenceConfidence(),
                    quality_flags=["benchmark_ground_truth_label"],
                    metadata={"task_id": sample_id, "simulation": meta.get("simulation")},
                )
                result.evidence_records.append(rec)
                result.stats["evidence_produced"] = result.stats.get("evidence_produced", 0) + 1

            # Telemetry Data Source Requirements
            for ds in data_sources:
                evidence_id = generate_deterministic_evidence_id(
                    source=EvidenceSource.CTI_REALM,
                    source_collection=record.source_collection,
                    source_record_id=sample_id,
                    source_field="ground_truth.data_sources",
                    span=None,
                    raw_value=ds,
                )
                prov = self.build_provenance_from_raw(
                    record=record,
                    source_field="ground_truth.data_sources",
                    original_value=ds,
                )
                rec = UnifiedEvidenceRecord(
                    evidence_id=evidence_id,
                    evidence_role=EvidenceRole.BENCHMARK_GROUND_TRUTH,
                    evidence_type=EvidenceType.TELEMETRY,
                    source=EvidenceSource.CTI_REALM,
                    raw_value=ds,
                    normalized_value=ds.lower(),
                    context=f"Required telemetry log source for {sample_id}",
                    provenance=prov,
                    confidence=EvidenceConfidence(),
                    quality_flags=["benchmark_data_source_requirement"],
                    metadata={"task_id": sample_id},
                )
                result.evidence_records.append(rec)
                result.stats["evidence_produced"] = result.stats.get("evidence_produced", 0) + 1

            # Detection Objective Prompt
            if ans_desc:
                evidence_id = generate_deterministic_evidence_id(
                    source=EvidenceSource.CTI_REALM,
                    source_collection=record.source_collection,
                    source_record_id=sample_id,
                    source_field="detection_description",
                    span=None,
                    raw_value=ans_desc,
                )
                prov = self.build_provenance_from_raw(
                    record=record,
                    source_field="detection_description",
                    original_value=ans_desc,
                )
                rec = UnifiedEvidenceRecord(
                    evidence_id=evidence_id,
                    evidence_role=EvidenceRole.BENCHMARK_GROUND_TRUTH,
                    evidence_type=EvidenceType.DETECTION,
                    source=EvidenceSource.CTI_REALM,
                    raw_value=ans_desc,
                    normalized_value=ans_desc,
                    context=f"Detection objective prompt for {sample_id}",
                    provenance=prov,
                    confidence=EvidenceConfidence(),
                    quality_flags=["benchmark_objective_prompt"],
                    metadata={"task_id": sample_id},
                )
                result.evidence_records.append(rec)
                result.stats["evidence_produced"] = result.stats.get("evidence_produced", 0) + 1

        # 2. Sigma Rules
        elif obj_type == "sigma_rule":
            title = meta.get("title", "Untitled Sigma Rule")
            evidence_id = generate_deterministic_evidence_id(
                source=EvidenceSource.CTI_REALM,
                source_collection=record.source_collection,
                source_record_id=record.source_record_id,
                source_field="title",
                span=None,
                raw_value=title,
            )
            prov = self.build_provenance_from_raw(
                record=record,
                source_field="title",
                original_value=title,
            )
            rec = UnifiedEvidenceRecord(
                evidence_id=evidence_id,
                evidence_role=EvidenceRole.REFERENCE_KNOWLEDGE,
                evidence_type=EvidenceType.DETECTION,
                source=EvidenceSource.CTI_REALM,
                raw_value=title,
                normalized_value=title,
                context=record.raw_text[:200] if record.raw_text else "",
                provenance=prov,
                confidence=EvidenceConfidence(),
                quality_flags=["sigma_candidate_rule"],
                metadata={
                    "techniques": meta.get("techniques", []),
                    "logsource": meta.get("logsource", {}),
                    "rule_path": meta.get("rule_path"),
                },
            )
            result.evidence_records.append(rec)
            result.stats["evidence_produced"] = result.stats.get("evidence_produced", 0) + 1

        # 3. Telemetry Table Metadata
        elif obj_type == "telemetry_table":
            table_name = record.source_record_id or meta.get("table_name", "unknown")
            evidence_id = generate_deterministic_evidence_id(
                source=EvidenceSource.CTI_REALM,
                source_collection=record.source_collection,
                source_record_id=table_name,
                source_field="table_name",
                span=None,
                raw_value=table_name,
            )
            prov = self.build_provenance_from_raw(
                record=record,
                source_field="table_name",
                original_value=table_name,
            )
            rec = UnifiedEvidenceRecord(
                evidence_id=evidence_id,
                evidence_role=EvidenceRole.OBSERVATION,
                evidence_type=EvidenceType.TELEMETRY,
                source=EvidenceSource.CTI_REALM,
                raw_value=table_name,
                normalized_value=table_name.lower(),
                context=f"Kusto telemetry table: {table_name}",
                provenance=prov,
                confidence=EvidenceConfidence(),
                quality_flags=["telemetry_schema_definition"],
                metadata=meta,
            )
            result.evidence_records.append(rec)
            result.stats["evidence_produced"] = result.stats.get("evidence_produced", 0) + 1

