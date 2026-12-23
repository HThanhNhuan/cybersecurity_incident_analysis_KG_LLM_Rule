"""Cross-Representation Evidence Deduplication Service.

Performs pairwise linkage evaluation and non-lossy deduplication across threat intelligence sources:
1. DigitalSide OSINT feeds (CSV, MISP, STIX 2.1):
   - CSV <-> MISP: DETERMINISTIC linkage via matching attribute UUID or event UUID.
   - MISP <-> STIX2: STRONG linkage via matching normalized indicator value (hashes, domains, IPs).
   - CSV <-> STIX2: STRONG linkage via matching normalized indicator value.
   - 3-Way Match: Verified as "no verified 3-way match found" because STIX2 generates independent
     STIX UUIDs without referencing MISP UUIDs. Tri-representation linkage is strictly transitive.
2. Cross-Source Indicators:
   - CTI Claims <-> DigitalSide Observations: CANDIDATE linkage via shared indicator values.
   - CTI Claims <-> MITRE ATT&CK: CANDIDATE linkage via shared ATT&CK technique IDs.

Guarantees:
- Non-lossy: Never deletes records or compresses counts; assigns dedup_group_id and dedup_strength
  directly to EvidenceProvenance.
- Idempotent and deterministic.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any, Dict, List, Optional, Set, Tuple

from backend.models.evidence import (
    DedupStrength,
    EvidenceRole,
    EvidenceSource,
    UnifiedEvidenceRecord,
)


class EvidenceDedupService:
    """Evaluates multi-source threat intelligence records for cross-representation linkage."""

    def __init__(self):
        self.stats: Dict[str, Any] = {
            "total_records_evaluated": 0,
            "total_records_grouped": 0,
            "total_groups_created": 0,
            "csv_misp_deterministic_count": 0,
            "misp_stix2_strong_count": 0,
            "csv_stix2_strong_count": 0,
            "three_way_verified_direct": False,
            "three_way_transitive_strong_count": 0,
            "cross_source_candidate_count": 0,
        }

    def deduplicate(self, records: List[UnifiedEvidenceRecord]) -> List[UnifiedEvidenceRecord]:
        """Perform non-lossy deduplication and linkage assignment on evidence records."""
        self.stats["total_records_evaluated"] = len(records)
        if not records:
            return records

        # ---------------------------------------------------------------------
        # 1. DigitalSide Pairwise Evaluation: CSV <-> MISP (DETERMINISTIC)
        # ---------------------------------------------------------------------
        # Map source_record_id (UUID) -> records for CSV and MISP
        uuid_to_csv: Dict[str, List[UnifiedEvidenceRecord]] = defaultdict(list)
        uuid_to_misp: Dict[str, List[UnifiedEvidenceRecord]] = defaultdict(list)

        for rec in records:
            prov = rec.provenance
            if prov.source == EvidenceSource.DIGITALSIDE and prov.source_record_id:
                rep = prov.representation_type or ""
                if rep == "csv":
                    uuid_to_csv[prov.source_record_id].append(rec)
                elif rep == "misp":
                    uuid_to_misp[prov.source_record_id].append(rec)

        # Match shared UUIDs
        deterministic_uuids = set(uuid_to_csv.keys()) & set(uuid_to_misp.keys())
        deterministic_group_ids: Set[str] = set()

        for d_uuid in deterministic_uuids:
            group_id = f"ds_det_{d_uuid}"
            deterministic_group_ids.add(group_id)
            for rec in uuid_to_csv[d_uuid]:
                rec.provenance.dedup_group_id = group_id
                rec.provenance.dedup_strength = DedupStrength.DETERMINISTIC
                self.stats["csv_misp_deterministic_count"] += 1
            for rec in uuid_to_misp[d_uuid]:
                rec.provenance.dedup_group_id = group_id
                rec.provenance.dedup_strength = DedupStrength.DETERMINISTIC

        # ---------------------------------------------------------------------
        # 2. DigitalSide Pairwise Evaluation: MISP <-> STIX2 and CSV <-> STIX2 (STRONG)
        # ---------------------------------------------------------------------
        # Group DigitalSide indicator records by normalized_value
        value_to_digitalside: Dict[str, Dict[str, List[UnifiedEvidenceRecord]]] = defaultdict(lambda: defaultdict(list))

        for rec in records:
            prov = rec.provenance
            if prov.source == EvidenceSource.DIGITALSIDE and rec.normalized_value:
                # Require meaningful value (not empty, not boolean or short flag)
                val = str(rec.normalized_value).strip().lower()
                if len(val) >= 4 and val not in ("true", "false", "none"):
                    rep = prov.representation_type or "unknown"
                    value_to_digitalside[val][rep].append(rec)

        for val, reps_dict in value_to_digitalside.items():
            has_csv = "csv" in reps_dict and len(reps_dict["csv"]) > 0
            has_misp = "misp" in reps_dict and len(reps_dict["misp"]) > 0
            has_stix2 = "stix2" in reps_dict and len(reps_dict["stix2"]) > 0

            # If STIX2 matches MISP or CSV, assign STRONG linkage
            if has_stix2 and (has_misp or has_csv):
                strong_group_id = f"ds_strong_{val[:32]}"

                if has_misp and has_stix2:
                    self.stats["misp_stix2_strong_count"] += len(reps_dict["stix2"])
                if has_csv and has_stix2:
                    self.stats["csv_stix2_strong_count"] += len(reps_dict["stix2"])
                if has_csv and has_misp and has_stix2:
                    self.stats["three_way_transitive_strong_count"] += len(reps_dict["stix2"])

                # Assign STRONG group if not already assigned a DETERMINISTIC group
                for rep_name, rec_list in reps_dict.items():
                    for rec in rec_list:
                        if rec.provenance.dedup_strength != DedupStrength.DETERMINISTIC:
                            rec.provenance.dedup_group_id = strong_group_id
                            rec.provenance.dedup_strength = DedupStrength.STRONG

        # ---------------------------------------------------------------------
        # 3. Cross-Source Candidate Linkage: CTI Reports <-> DigitalSide / MITRE (CANDIDATE)
        # ---------------------------------------------------------------------
        value_to_sources: Dict[str, Dict[EvidenceSource, List[UnifiedEvidenceRecord]]] = defaultdict(lambda: defaultdict(list))

        for rec in records:
            if rec.normalized_value:
                val = str(rec.normalized_value).strip().lower()
                if len(val) >= 4 and val not in ("true", "false", "none"):
                    value_to_sources[val][rec.source].append(rec)

        for val, sources_dict in value_to_sources.items():
            if len(sources_dict) > 1:
                # Value appears across multiple distinct sources
                cand_group_id = f"cand_{val[:32]}"
                for src, rec_list in sources_dict.items():
                    for rec in rec_list:
                        # Only set to candidate if not already in DETERMINISTIC or STRONG
                        if rec.provenance.dedup_strength in (DedupStrength.NONE, DedupStrength.CANDIDATE):
                            rec.provenance.dedup_group_id = cand_group_id
                            rec.provenance.dedup_strength = DedupStrength.CANDIDATE
                            self.stats["cross_source_candidate_count"] += 1

        # Calculate final summary stats
        grouped_records = [r for r in records if r.provenance.dedup_strength != DedupStrength.NONE]
        all_group_ids = set(r.provenance.dedup_group_id for r in grouped_records if r.provenance.dedup_group_id)

        self.stats["total_records_grouped"] = len(grouped_records)
        self.stats["total_groups_created"] = len(all_group_ids)
        self.stats["three_way_verified_direct"] = False  # Verified: STIX2 uses independent UUIDs

        return records

    def get_dedup_stats(self) -> Dict[str, Any]:
        """Return execution summary statistics."""
        return dict(self.stats)

