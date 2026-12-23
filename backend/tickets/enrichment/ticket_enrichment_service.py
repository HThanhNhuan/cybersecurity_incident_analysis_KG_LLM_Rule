"""Ticket Enrichment Service for Phase ST-2.

Orchestrates runtime-safe grounding of normalized SecurityTickets against
authentic evidence, canonical entities, and MITRE ATT&CK reference data.
Enforces strict fail-closed evaluation isolation and zero semantic inference.
"""

from __future__ import annotations

from datetime import datetime, timezone
import re
from typing import Any, Dict, List, Optional, Set, Tuple

from backend.graph.knowledge_graph_builder import EvaluationLabelStore
from backend.tickets.enrichment.attack_reference_grounder import (
    ATTACK_TECHNIQUE_REGEX,
    AttackReferenceGrounder,
)
from backend.tickets.enrichment.canonical_grounder import CanonicalGrounder
from backend.tickets.enrichment.enrichment_config import SecurityTicketEnrichmentConfig
from backend.tickets.enrichment.enrichment_models import (
    AttackGrounding,
    EnrichedSecurityTicket,
    EnrichmentProvenance,
    EnrichmentQualityReport,
    GroundedEntity,
    GroundedEvidenceReference,
)
from backend.tickets.enrichment.enrichment_serializer import compute_enrichment_hash
from backend.tickets.enrichment.runtime_evidence_index import RuntimeEvidenceIndex
from backend.tickets.ticket_models import NormalizedSecurityTicket, ObservableRole

FORBIDDEN_EVALUATION_KEYS: Set[str] = {
    "target_evidence_ids",
    "expected_attack_ids",
    "expected_target_entities",
    "expected_analytics",
    "expected_log_sources",
    "ground_truth_label",
    "evaluation_label_store",
    "evaluation_store",
    "benchmark_labels",
}


class TicketEnrichmentService:
    """Core service for ST-2 runtime-safe SecurityTicket enrichment and grounding."""

    def __init__(
        self,
        config: Optional[SecurityTicketEnrichmentConfig] = None,
        evidence_index: Optional[RuntimeEvidenceIndex] = None,
        canonical_grounder: Optional[CanonicalGrounder] = None,
        attack_grounder: Optional[AttackReferenceGrounder] = None,
    ) -> None:
        self.config = config or SecurityTicketEnrichmentConfig()
        self.evidence_index = evidence_index or RuntimeEvidenceIndex(
            catalog_path=self.config.evidence_catalog_path,
            max_matches_per_obs=self.config.max_evidence_matches_per_observable,
        )
        self.canonical_grounder = canonical_grounder or CanonicalGrounder(
            canonical_entities_path=self.config.canonical_entities_path,
            allow_strong_grounding=self.config.allow_strong_grounding,
            max_entities_per_obs=self.config.max_entities_per_observable,
        )
        self.attack_grounder = attack_grounder or AttackReferenceGrounder(
            attack_stix_path=self.config.attack_stix_path,
        )

    def _validate_runtime_isolation(self, ticket: Any, kwargs: Dict[str, Any]) -> None:
        """Enforce strict runtime isolation: fail closed on any evaluation artifact or forbidden key."""
        # 1. Reject EvaluationLabelStore
        if isinstance(ticket, EvaluationLabelStore):
            raise TypeError("EvaluationLabelStore is strictly forbidden in TicketEnrichmentService.")
        for k, v in kwargs.items():
            if isinstance(v, EvaluationLabelStore):
                raise TypeError(
                    f"EvaluationLabelStore is strictly forbidden in TicketEnrichmentService (passed in '{k}')."
                )

        # 2. Check forbidden keys in kwargs
        for k in FORBIDDEN_EVALUATION_KEYS:
            if k in kwargs:
                raise ValueError(
                    f"Evaluation ground-truth parameter '{k}' is strictly prohibited in runtime TicketEnrichmentService."
                )

        # 3. Check forbidden keys in ticket (fail closed on key presence regardless of value)
        if isinstance(ticket, dict):
            for k in FORBIDDEN_EVALUATION_KEYS:
                if k in ticket:
                    raise ValueError(
                        f"Evaluation ground-truth key '{k}' found inside ticket dictionary. Runtime tickets must not contain evaluation fields."
                    )
            for meta_key in ("metadata", "normalization_metadata"):
                meta = ticket.get(meta_key)
                if isinstance(meta, dict):
                    for k in FORBIDDEN_EVALUATION_KEYS:
                        if k in meta:
                            raise ValueError(
                                f"Evaluation ground-truth key '{k}' found inside ticket {meta_key}. Runtime tickets must not contain evaluation fields."
                            )
        else:
            for k in FORBIDDEN_EVALUATION_KEYS:
                if hasattr(ticket, k):
                    raise ValueError(
                        f"Evaluation ground-truth attribute '{k}' found on ticket object. Runtime tickets must not contain evaluation fields."
                    )
            for meta_key in ("metadata", "normalization_metadata"):
                meta = getattr(ticket, meta_key, None)
                if isinstance(meta, dict):
                    for k in FORBIDDEN_EVALUATION_KEYS:
                        if k in meta:
                            raise ValueError(
                                f"Evaluation ground-truth key '{k}' found inside ticket {meta_key}. Runtime tickets must not contain evaluation fields."
                            )

        # 4. Check for evaluation graph scope
        for k, v in kwargs.items():
            scope = getattr(v, "scope", None) or getattr(v, "graph_scope", None)
            if str(scope).lower() in ("evaluation_only", "graphscope.evaluation_only"):
                raise ValueError(
                    f"Evaluation-only scope detected in argument '{k}'. ST-2 strictly operates in runtime scope."
                )

    def enrich(
        self,
        ticket: Any,
        **kwargs: Any,
    ) -> EnrichedSecurityTicket:
        """Enrich a NormalizedSecurityTicket with runtime-safe grounded evidence, entities, and ATT&CK references.

        Args:
            ticket: NormalizedSecurityTicket instance or dictionary.
            **kwargs: Extra parameters (checked for forbidden evaluation keys).

        Returns:
            EnrichedSecurityTicket with complete provenance and diagnostic quality report.
        """
        # Step 1: Enforce fail-closed evaluation isolation
        self._validate_runtime_isolation(ticket, kwargs)

        # Step 2: Validate/adapt ticket model
        if isinstance(ticket, dict):
            normalized_ticket = NormalizedSecurityTicket(**ticket)
        elif isinstance(ticket, NormalizedSecurityTicket):
            normalized_ticket = ticket
        else:
            raise TypeError(
                f"Expected NormalizedSecurityTicket or dict, received {type(ticket).__name__}"
            )

        # Step 3: Execute deterministic grounding loop
        grounded_evidence_list: List[GroundedEvidenceReference] = []
        grounded_entities_list: List[GroundedEntity] = []
        grounded_attacks_list: List[AttackGrounding] = []

        grounded_obs_values: Set[str] = set()
        evidence_obs_values: Set[str] = set()
        total_rejected_matches = 0

        for obs in normalized_ticket.observables:
            obs_grounded = False

            # (a) Runtime Safe Evidence Grounding
            ev_refs, rejected_count = self.evidence_index.lookup(obs)
            total_rejected_matches += rejected_count
            if ev_refs:
                grounded_evidence_list.extend(ev_refs)
                evidence_obs_values.add(obs.normalized_value)
                obs_grounded = True

            # (b) Canonical Entity Grounding
            entities = self.canonical_grounder.lookup(obs)
            if entities:
                grounded_entities_list.extend(entities)
                obs_grounded = True

            # (c) Explicit ATT&CK Reference Grounding (Zero semantic text inference)
            if obs.type == "attack_technique_id" or ATTACK_TECHNIQUE_REGEX.match(obs.normalized_value):
                atk_grounding = self.attack_grounder.lookup(obs.normalized_value)
                if atk_grounding:
                    grounded_attacks_list.append(atk_grounding)
                    obs_grounded = True

            if obs_grounded:
                grounded_obs_values.add(obs.normalized_value)

        # Also check explicit mitre_mapping on ticket (if populated by upstream explicit extraction)
        for m in normalized_ticket.mitre_mapping:
            if m.technique_id and ATTACK_TECHNIQUE_REGEX.match(m.technique_id):
                atk_grounding = self.attack_grounder.lookup(m.technique_id)
                if atk_grounding:
                    grounded_attacks_list.append(atk_grounding)

        # Step 4: Deterministic Deduplication and Ordering
        # Deduplicate evidence by (observable_value, evidence_id)
        seen_ev_keys: Set[Tuple[str, str]] = set()
        final_evidence: List[GroundedEvidenceReference] = []
        for ev in grounded_evidence_list:
            ev_key = (ev.observable_value, ev.evidence_id)
            if ev_key not in seen_ev_keys:
                seen_ev_keys.add(ev_key)
                final_evidence.append(ev)
        final_evidence.sort(key=lambda x: (x.observable_value, x.evidence_id))

        # Deduplicate entities by (observable_value, canonical_entity_id)
        seen_ent_keys: Set[Tuple[str, str]] = set()
        final_entities: List[GroundedEntity] = []
        for ent in grounded_entities_list:
            ent_key = (ent.observable_value, ent.canonical_entity_id)
            if ent_key not in seen_ent_keys:
                seen_ent_keys.add(ent_key)
                final_entities.append(ent)
        final_entities.sort(key=lambda x: x.canonical_entity_id)

        # Enforce ATT&CK STIX authority over legacy canonical labels for ATT&CK techniques
        for ent in final_entities:
            atk_lookup = None
            if ATTACK_TECHNIQUE_REGEX.match(ent.canonical_value):
                atk_lookup = self.attack_grounder.lookup(ent.canonical_value)
            elif ATTACK_TECHNIQUE_REGEX.match(ent.canonical_entity_id):
                atk_lookup = self.attack_grounder.lookup(ent.canonical_entity_id)

            if atk_lookup and atk_lookup.technique_name != ent.display_name:
                ent.legacy_display_name = ent.display_name
                ent.display_name = atk_lookup.technique_name

        # Deduplicate attacks by attack_id
        seen_atk_ids: Set[str] = set()
        final_attacks: List[AttackGrounding] = []
        for atk in grounded_attacks_list:
            if atk.attack_id not in seen_atk_ids:
                seen_atk_ids.add(atk.attack_id)
                final_attacks.append(atk)
        final_attacks.sort(key=lambda x: x.attack_id)

        # Step 5: Compute Quality Metrics & Diagnostics
        total_obs = len(normalized_ticket.observables)
        grounded_obs_count = len(grounded_obs_values)
        evidence_obs_count = len(evidence_obs_values)

        obs_coverage = round(grounded_obs_count / total_obs, 4) if total_obs > 0 else 0.0
        ev_coverage = round(evidence_obs_count / total_obs, 4) if total_obs > 0 else 0.0

        # ST-2.3 Eligible Grounding Observables (exclude SOURCE_CONTEXT)
        eligible_observables = [
            o for o in normalized_ticket.observables
            if getattr(o, "role", None) != ObservableRole.SOURCE_CONTEXT
        ]
        eligible_grounding_obs_count = len(eligible_observables)
        grounded_eligible_obs_count = len([
            o for o in eligible_observables
            if o.normalized_value in grounded_obs_values
        ])
        eligible_coverage = (
            round(grounded_eligible_obs_count / eligible_grounding_obs_count, 4)
            if eligible_grounding_obs_count > 0 else 0.0
        )

        # ST-2.3 Attack References Metrics
        attack_refs = [
            o for o in normalized_ticket.observables
            if getattr(o, "role", None) == ObservableRole.ATTACK_REFERENCE
            or o.type == "attack_technique_id"
            or ATTACK_TECHNIQUE_REGEX.match(o.normalized_value)
        ]
        attack_ref_count = len(attack_refs)
        grounded_attack_ref_count = len([
            o for o in attack_refs
            if o.normalized_value in grounded_obs_values
            or any(a.attack_id == o.normalized_value.upper() for a in final_attacks)
        ])

        warnings: List[str] = []
        if total_obs > 0 and obs_coverage < 0.5:
            warnings.append(
                f"Low observable grounding coverage ({obs_coverage:.1%}): "
                f"{grounded_obs_count}/{total_obs} observables grounded."
            )
        if total_rejected_matches > 0:
            warnings.append(
                f"Isolated and rejected {total_rejected_matches} benchmark ground-truth evidence match(es)."
            )

        quality_report = EnrichmentQualityReport(
            total_observables=total_obs,
            grounded_observable_count=grounded_obs_count,
            grounded_evidence_count=len(final_evidence),
            grounded_entity_count=len(final_entities),
            grounded_attack_count=len(final_attacks),
            observable_grounding_coverage=obs_coverage,
            evidence_grounding_coverage=ev_coverage,
            eligible_grounding_observables=eligible_grounding_obs_count,
            grounded_eligible_observables=grounded_eligible_obs_count,
            eligible_grounding_coverage=eligible_coverage,
            attack_reference_count=attack_ref_count,
            grounded_attack_reference_count=grounded_attack_ref_count,
            warnings=warnings,
            errors=[],
        )

        runtime_sources = sorted(
            list(
                self.evidence_index.sources_used
                | ({"enterprise_attack"} if self.attack_grounder.attack_objects_indexed > 0 else set())
            )
        )

        provenance = EnrichmentProvenance(
            enriched_at=datetime.now(timezone.utc),
            enricher_version="1.0",
            config_hash=self.config.compute_config_hash(),
            allow_strong_grounding=self.config.allow_strong_grounding,
            runtime_evidence_records_indexed=self.evidence_index.records_indexed,
            canonical_entities_indexed=self.canonical_grounder.entities_indexed,
            attack_objects_indexed=self.attack_grounder.attack_objects_indexed,
            runtime_unsafe_matches_rejected=total_rejected_matches,
            evidence_catalog_sha256=self.evidence_index.artifact_sha256,
            canonical_entities_sha256=self.canonical_grounder.artifact_sha256,
            attack_stix_sha256=self.attack_grounder.artifact_sha256,
            attack_dataset_revision=self.attack_grounder.dataset_revision,
            runtime_sources_used=runtime_sources,
        )

        # Step 6: Construct and Hash EnrichedSecurityTicket
        ticket_data = normalized_ticket.model_dump()
        ticket_data["grounded_evidence"] = [e.model_dump() for e in final_evidence]
        ticket_data["grounded_entities"] = [e.model_dump() for e in final_entities]
        ticket_data["grounded_attacks"] = [a.model_dump() for a in final_attacks]
        ticket_data["enrichment_provenance"] = provenance.model_dump()
        ticket_data["enrichment_quality"] = quality_report.model_dump()

        # Compute deterministic hash over content
        enrichment_hash = compute_enrichment_hash(ticket_data)
        ticket_data["enrichment_hash"] = enrichment_hash

        return EnrichedSecurityTicket(**ticket_data)

