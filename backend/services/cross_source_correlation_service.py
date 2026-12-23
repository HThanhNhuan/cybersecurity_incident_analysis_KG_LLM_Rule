"""Cross-Source Correlation Service for Multi-Source Threat Intelligence.

Builds and audits EvidenceCorrelation links across:
- CTI-REALM
- MITRE ATT&CK
- DigitalSide

Distinguishes:
1. Representation Duplicates: Multiple representations of the same underlying record within DigitalSide
   (CSV <-> MISP with matching UUID, MISP <-> STIX2 with matching hash/indicator).
2. Cross-Source Entity Agreement: Distinct dataset/source domains agreeing on threat entities
   (CTI claim <-> MITRE reference knowledge, CTI claim <-> DigitalSide observation, etc.).
   Disclaimer: Entity agreement across distinct dataset/source domains. This does not imply source independence.
"""

from __future__ import annotations

import uuid
from collections import Counter, defaultdict
from typing import Any, Dict, List, Optional, Set, Tuple

from backend.models.canonical_entity import (
    CANONICAL_ENTITY_NAMESPACE,
    CanonicalEntity,
    CorrelationType,
    EvidenceCorrelation,
    ResolutionStrength,
)


class CrossSourceCorrelationService:
    """Manages cross-source correlation analysis and generation of EvidenceCorrelation records."""

    def __init__(self):
        pass

    def build_correlations(
        self,
        canonical_entities: List[CanonicalEntity],
    ) -> List[EvidenceCorrelation]:
        """Generate all deterministic and strong EvidenceCorrelation records for resolved CanonicalEntities."""
        correlations: List[EvidenceCorrelation] = []

        # Correlations for resolved CanonicalEntity records
        for ce in canonical_entities:
            # We generate a correlation if multiple evidence items exist or multiple sources exist
            if len(ce.source_evidence_ids) >= 2 or len(ce.source_names) >= 2:
                corr = self.create_correlation_for_entity(ce)
                correlations.append(corr)

        return correlations

    def create_correlation_for_entity(self, ce: CanonicalEntity) -> EvidenceCorrelation:
        """Create an EvidenceCorrelation record for an auto-merged CanonicalEntity."""
        corr_type = self._determine_correlation_type(ce.entity_type)
        ev_key = ",".join(sorted(ce.source_evidence_ids))
        corr_id = str(uuid.uuid5(CANONICAL_ENTITY_NAMESPACE, f"corr|{ce.canonical_entity_id}|{ev_key}"))

        # Build informative rationale
        basis_str = ", ".join(ce.resolution_basis) if ce.resolution_basis else "exact match"
        src_str = ", ".join(ce.source_names)
        rationale = f"Correlated {len(ce.source_evidence_ids)} evidence item(s) across {len(ce.source_names)} source(s) [{src_str}] via {basis_str}"

        return EvidenceCorrelation(
            correlation_id=corr_id,
            canonical_entity_id=ce.canonical_entity_id,
            evidence_ids=ce.source_evidence_ids,
            sources=ce.source_names,
            correlation_type=corr_type,
            strength=ce.resolution_strength,
            rationale=rationale,
            source_count=len(ce.source_names),
        )

    def _determine_correlation_type(self, entity_type: str) -> CorrelationType:
        """Map entity type to semantic correlation type."""
        mapping = {
            "attack_technique": CorrelationType.SAME_ATTACK_TECHNIQUE,
            "attack_tactic": CorrelationType.SAME_ATTACK_TECHNIQUE,
            "threat_actor": CorrelationType.SAME_THREAT_ACTOR,
            "malware": CorrelationType.SAME_MALWARE,
            "campaign": CorrelationType.SAME_CAMPAIGN,
            "cve": CorrelationType.SAME_CVE,
            "ipv4": CorrelationType.SAME_INDICATOR,
            "domain": CorrelationType.SAME_INDICATOR,
            "url": CorrelationType.SAME_INDICATOR,
            "md5": CorrelationType.SAME_INDICATOR,
            "sha1": CorrelationType.SAME_INDICATOR,
            "sha256": CorrelationType.SAME_INDICATOR,
        }
        return mapping.get(entity_type, CorrelationType.SAME_ENTITY)

    def analyze_correlations(
        self,
        canonical_entities: List[CanonicalEntity],
        correlations: List[EvidenceCorrelation],
    ) -> Dict[str, Any]:
        """Perform in-depth analysis separating representation duplicates from cross-source entity agreement."""
        rep_duplicates_count = 0
        cross_source_agreement_count = 0

        overlap_by_pair = {
            "cti_realm_and_mitre_attack": 0,
            "cti_realm_and_digitalside": 0,
            "mitre_attack_and_digitalside": 0,
            "cti_realm_and_mitre_attack_and_digitalside": 0,
        }

        by_type_counts = Counter()
        by_strength_counts = Counter()

        for ce in canonical_entities:
            srcs = set(ce.source_names)
            by_strength_counts[ce.resolution_strength.value] += 1
            by_type_counts[ce.entity_type] += 1

            has_cti = any("cti" in s for s in srcs)
            has_mitre = any("mitre" in s for s in srcs)
            has_ds = any("digitalside" in s for s in srcs)

            # Check if this entity represents DigitalSide representation duplication
            is_ds_rep_duplicate = (
                has_ds and not has_cti and not has_mitre and len(ce.source_evidence_ids) > 1
            )
            if is_ds_rep_duplicate:
                rep_duplicates_count += 1

            # Check if cross-source entity agreement exists across >= 2 source domains
            is_cross_source = len(srcs) >= 2
            if is_cross_source:
                cross_source_agreement_count += 1

            if has_cti and has_mitre and has_ds:
                overlap_by_pair["cti_realm_and_mitre_attack_and_digitalside"] += 1
            if has_cti and has_mitre:
                overlap_by_pair["cti_realm_and_mitre_attack"] += 1
            if has_cti and has_ds:
                overlap_by_pair["cti_realm_and_digitalside"] += 1
            if has_mitre and has_ds:
                overlap_by_pair["mitre_attack_and_digitalside"] += 1

        return {
            "total_canonical_entities": len(canonical_entities),
            "total_correlations_generated": len(correlations),
            "cross_source_entity_agreement_count": cross_source_agreement_count,
            "cross_source_entity_agreement_note": (
                "Entity agreement across distinct dataset/source domains. "
                "This does not imply source independence."
            ),
            "representation_duplicate_count": rep_duplicates_count,
            "representation_duplicate_cluster_count": rep_duplicates_count,
            "cross_source_overlap_matrix": overlap_by_pair,
            "breakdown_by_strength": dict(by_strength_counts),
            "breakdown_by_entity_type": dict(by_type_counts),
        }
