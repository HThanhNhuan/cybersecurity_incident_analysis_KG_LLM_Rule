"""Exact Match Retriever.

Provides deterministic, type-safe exact indicator and entity retrieval across
the unified evidence catalog.

Invariants:
- Strictly NO substring matching for deterministic exact matches.
- Strict type safety: IPv4 queries only match IPv4 evidence, domain queries only
  match domain evidence, hashes only match hashes of the identical algorithm.
- MITRE ATT&CK technique IDs (e.g., T1059, T1059.001) and tactic IDs (e.g., TA0002)
  match canonical taxonomy nodes and grounded technique evidence.
- Canonical entity IDs match directly.
- Provenance and quality flags are preserved in every returned RetrievalResult.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Set, Tuple

from backend.models.evidence import EvidenceType, UnifiedEvidenceRecord
from backend.models.retrieval_result import RetrievalResult
from backend.models.security_ticket import SecurityTicket
from backend.services.normalization_service import NormalizationService


class ExactMatchRetriever:
    """Deterministic exact retriever for indicators, ATT&CK IDs, and canonical entities."""

    SUPPORTED_IOC_TYPES = {"ipv4", "domain", "url", "md5", "sha1", "sha256", "cve"}

    def __init__(
        self,
        evidence_records: List[UnifiedEvidenceRecord],
        evidence_to_canonical_map: Optional[Dict[str, List[str]]] = None,
    ):
        self.evidence_records = evidence_records
        self.evidence_by_id: Dict[str, UnifiedEvidenceRecord] = {r.evidence_id: r for r in evidence_records}
        self.evidence_to_canonical_map = evidence_to_canonical_map or {}

        # Indices:
        # 1. (ioc_type, normalized_value) -> List[evidence_id]
        self.ioc_index: Dict[Tuple[str, str], List[str]] = {}
        # 2. attack_id -> List[evidence_id] (e.g. T1059, T1059.001, TA0002)
        self.attack_id_index: Dict[str, List[str]] = {}
        # 3. canonical_id -> List[evidence_id] (e.g. domain:example.com)
        self.canonical_id_index: Dict[str, List[str]] = {}
        # 4. (entity_type, normalized_name) -> List[evidence_id]
        self.named_entity_index: Dict[Tuple[str, str], List[str]] = {}

        self._build_indices()

    def _build_indices(self) -> None:
        """Construct exact lookup tables from evidence catalog and canonical map."""
        for rec in self.evidence_records:
            eid = rec.evidence_id
            raw = (rec.raw_value or "").strip()
            norm = (rec.normalized_value or raw).strip()

            # Map canonical entity IDs
            associated_cids = self.evidence_to_canonical_map.get(eid, [])
            for cid in associated_cids:
                self.canonical_id_index.setdefault(cid, []).append(eid)
            if rec.metadata.get("canonical_entity_id"):
                cid = rec.metadata["canonical_entity_id"]
                self.canonical_id_index.setdefault(cid, []).append(eid)

            # Detect indicator type
            ioc_type = self._detect_record_ioc_type(rec)
            if ioc_type and norm:
                key = (ioc_type, norm.lower())
                self.ioc_index.setdefault(key, []).append(eid)

            # Detect MITRE ATT&CK technique or tactic ID
            attack_ids = self._extract_record_attack_ids(rec)
            for aid in attack_ids:
                self.attack_id_index.setdefault(aid.upper(), []).append(eid)

            # Detect named threat entity (malware, threat_actor, tool)
            entity_type, entity_name = self._detect_named_entity(rec)
            if entity_type and entity_name:
                key = (entity_type, entity_name.lower())
                self.named_entity_index.setdefault(key, []).append(eid)

    def _detect_record_ioc_type(self, rec: UnifiedEvidenceRecord) -> Optional[str]:
        """Detect type-safe indicator type of evidence record."""
        meta_type = (rec.metadata.get("indicator_type") or rec.metadata.get("ioc_type") or "").lower()
        if meta_type in self.SUPPORTED_IOC_TYPES:
            return meta_type
        if meta_type in ("ip-dst", "ip-src", "ip"):
            return "ipv4"
        if meta_type in ("domain", "hostname"):
            return "domain"

        # Check evidence_type enum
        ev_type = str(rec.evidence_type)
        val = rec.normalized_value or rec.raw_value or ""

        # CVE
        if re.match(r"^CVE-\d{4}-\d{4,7}$", val, re.IGNORECASE):
            return "cve"
        # URL
        if val.startswith("http://") or val.startswith("https://"):
            return "url"
        # IPv4
        parts = val.split(".")
        if len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255 for p in parts):
            return "ipv4"
        # Hashes
        if len(val) == 64 and all(c in "0123456789abcdefABCDEF" for c in val):
            return "sha256"
        if len(val) == 40 and all(c in "0123456789abcdefABCDEF" for c in val):
            return "sha1"
        if len(val) == 32 and all(c in "0123456789abcdefABCDEF" for c in val):
            return "md5"
        # Domain (strict RFC FQDN)
        if "indicator_network" in ev_type:
            try:
                norm_d = NormalizationService.normalize_domain(val)
                return "domain"
            except Exception:
                pass

        return None

    def _extract_record_attack_ids(self, rec: UnifiedEvidenceRecord) -> Set[str]:
        """Extract ATT&CK IDs directly attached to this evidence record."""
        ids: Set[str] = set()

        # Check raw/normalized value
        for val in (rec.raw_value, rec.normalized_value):
            if val and re.match(r"^T\d{4}(?:\.\d{3})?$", val, re.IGNORECASE):
                ids.add(val.upper())
            elif val and re.match(r"^TA\d{4}$", val, re.IGNORECASE):
                ids.add(val.upper())

        # Check metadata
        for k in ("technique_id", "tactic_id", "attack_id", "external_id", "mitre_id"):
            val = rec.metadata.get(k)
            if val and isinstance(val, str):
                if re.match(r"^T\d{4}(?:\.\d{3})?$", val, re.IGNORECASE) or re.match(r"^TA\d{4}$", val, re.IGNORECASE):
                    ids.add(val.upper())
            elif isinstance(val, list):
                for item in val:
                    if isinstance(item, str) and (re.match(r"^T\d{4}(?:\.\d{3})?$", item, re.IGNORECASE) or re.match(r"^TA\d{4}$", item, re.IGNORECASE)):
                        ids.add(item.upper())

        # Check entity_refs
        for ref in rec.entity_refs:
            ref_id = ref.canonical_id or ""
            if ref_id.startswith("attack-technique:") or ref_id.startswith("attack-tactic:"):
                cand = ref_id.split(":", 1)[1]
                if re.match(r"^T\d{4}(?:\.\d{3})?$", cand, re.IGNORECASE) or re.match(r"^TA\d{4}$", cand, re.IGNORECASE):
                    ids.add(cand.upper())

        return ids

    def _detect_named_entity(self, rec: UnifiedEvidenceRecord) -> Tuple[Optional[str], Optional[str]]:
        """Extract type-safe threat actor, malware, or tool names."""
        for ref in rec.entity_refs:
            if ref.entity_type in ("malware", "threat_actor", "tool"):
                val = ref.display_value or ref.canonical_value or rec.normalized_value or rec.raw_value
                if val:
                    return ref.entity_type, val.strip()

        meta_type = rec.metadata.get("entity_type")
        if meta_type in ("malware", "threat_actor", "tool"):
            name = rec.metadata.get("name") or rec.normalized_value or rec.raw_value
            if name:
                return meta_type, name.strip()

        return None, None

    def retrieve(
        self,
        iocs: Optional[List[Tuple[str, str]]] = None,
        attack_ids: Optional[List[str]] = None,
        canonical_ids: Optional[List[str]] = None,
        named_entities: Optional[List[Tuple[str, str]]] = None,
        top_k: int = 50,
    ) -> List[RetrievalResult]:
        """Perform deterministic exact matching across configured lookup dimensions."""
        matched_evidence_ids: Set[str] = set()
        match_details: Dict[str, Dict[str, Any]] = {}

        # 1. Exact IOC matching (strict type-safe)
        if iocs:
            for ioc_type, raw_val in iocs:
                ioc_type_clean = ioc_type.lower().strip()
                if not raw_val or ioc_type_clean not in self.SUPPORTED_IOC_TYPES:
                    continue
                try:
                    norm_val = NormalizationService.normalize_indicator(ioc_type_clean, raw_val)
                except Exception:
                    norm_val = raw_val.strip().lower()

                key = (ioc_type_clean, norm_val.lower())
                matching_eids = self.ioc_index.get(key, [])
                for eid in matching_eids:
                    matched_evidence_ids.add(eid)
                    match_details.setdefault(eid, {"match_types": []})["match_types"].append(
                        f"exact_ioc:{ioc_type_clean}={norm_val}"
                    )

        # 2. Exact MITRE ATT&CK technique/tactic matching
        if attack_ids:
            for aid in attack_ids:
                clean_aid = aid.strip().upper()
                matching_eids = self.attack_id_index.get(clean_aid, [])
                for eid in matching_eids:
                    matched_evidence_ids.add(eid)
                    match_details.setdefault(eid, {"match_types": []})["match_types"].append(
                        f"exact_attack:{clean_aid}"
                    )

        # 3. Exact Canonical Entity ID matching
        if canonical_ids:
            for cid in canonical_ids:
                clean_cid = cid.strip()
                matching_eids = self.canonical_id_index.get(clean_cid, [])
                for eid in matching_eids:
                    matched_evidence_ids.add(eid)
                    match_details.setdefault(eid, {"match_types": []})["match_types"].append(
                        f"exact_canonical:{clean_cid}"
                    )

        # 4. Exact Named Entity matching (type-safe)
        if named_entities:
            for etype, ename in named_entities:
                key = (etype.lower().strip(), ename.lower().strip())
                matching_eids = self.named_entity_index.get(key, [])
                for eid in matching_eids:
                    matched_evidence_ids.add(eid)
                    match_details.setdefault(eid, {"match_types": []})["match_types"].append(
                        f"exact_entity:{key[0]}={key[1]}"
                    )

        # Convert to RetrievalResult objects
        results: List[RetrievalResult] = []
        for rank, eid in enumerate(sorted(matched_evidence_ids), start=1):
            if rank > top_k:
                break
            rec = self.evidence_by_id[eid]
            prov = rec.provenance.model_dump() if rec.provenance else None
            details = match_details.get(eid, {})

            res = RetrievalResult(
                evidence_id=eid,
                source=str(rec.source),
                evidence_type=str(rec.evidence_type),
                raw_value=rec.raw_value or "",
                normalized_value=rec.normalized_value or "",
                context=rec.context or "",
                canonical_entity_ids=self.evidence_to_canonical_map.get(eid, []),
                retrieval_method="exact_match",
                raw_score=1.0,
                rank=rank,
                fused_score=1.0,
                provenance=prov,
                quality_flags=list(rec.quality_flags),
                metadata={
                    "match_types": details.get("match_types", []),
                    "deterministic_priority": True,
                },
            )
            results.append(res)

        return results

    def retrieve_for_ticket(self, ticket: SecurityTicket, top_k: int = 50) -> List[RetrievalResult]:
        """Extract observables and ATT&CK hints from SecurityTicket and execute exact retrieval."""
        iocs: List[Tuple[str, str]] = []
        for ioc in ticket.iocs:
            iocs.append((str(ioc.type), ioc.value))

        # Check telemetry
        if ticket.telemetry.domain:
            iocs.append(("domain", ticket.telemetry.domain))
        if ticket.telemetry.url:
            iocs.append(("url", ticket.telemetry.url))

        # Check MITRE mappings
        attack_ids: List[str] = [m.technique_id for m in ticket.mitre_mapping if m.technique_id]

        return self.retrieve(iocs=iocs, attack_ids=attack_ids, top_k=top_k)
