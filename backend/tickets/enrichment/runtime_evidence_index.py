"""Runtime-safe evidence index for ST-2.

Indexes authentic evidence from the unified evidence catalog while strictly
excluding and rejecting any EvidenceRole.BENCHMARK_GROUND_TRUTH records.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from backend.models.evidence import EvidenceRole
from backend.tickets.enrichment.enrichment_models import GroundedEvidenceReference
from backend.tickets.ticket_models import NormalizedObservable

SAFE_ROLES: Set[str] = {
    EvidenceRole.OBSERVATION.value,
    EvidenceRole.SOURCE_CLAIM.value,
    EvidenceRole.REFERENCE_KNOWLEDGE.value,
    "observation",
    "source_claim",
    "reference_knowledge",
}

BENCHMARK_ROLES: Set[str] = {
    EvidenceRole.BENCHMARK_GROUND_TRUTH.value,
    "benchmark_ground_truth",
}


def is_runtime_safe_evidence(record: Dict[str, Any]) -> bool:
    """Return True if evidence record has a safe runtime role and is not benchmark ground truth."""
    role = record.get("evidence_role")
    if not role or role in BENCHMARK_ROLES:
        return False
    return role in SAFE_ROLES


def normalize_indicator_type(itype: Optional[str]) -> Optional[str]:
    """Map legacy/MISP/source indicator types to normalized observable types."""
    if not itype:
        return None
    itype = itype.lower().strip()
    if itype in ("ip-dst", "ip-src", "ipv4-addr", "ip"):
        return "ipv4"
    if itype in ("ipv6-addr",):
        return "ipv6"
    if itype in ("link", "uri"):
        return "url"
    if itype in ("hash-md5", "md5"):
        return "md5"
    if itype in ("hash-sha1", "sha1"):
        return "sha1"
    if itype in ("hash-sha256", "sha256"):
        return "sha256"
    if itype in ("domain-name", "hostname", "domain"):
        return "domain"
    if itype in ("cve",):
        return "cve"
    return itype


def compute_artifact_sha256(path_str: Optional[str] = None, in_memory_data: Optional[Any] = None) -> str:
    """Compute physical file SHA-256 if file exists; fallback to canonical JSON hash for in-memory fixtures."""
    import hashlib
    if path_str:
        p = Path(path_str)
        if p.is_file():
            h = hashlib.sha256()
            with open(p, "rb") as f:
                while chunk := f.read(65536):
                    h.update(chunk)
            return h.hexdigest()
    if in_memory_data is not None:
        canonical = json.dumps(in_memory_data, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
        import hashlib
        return hashlib.sha256(canonical).hexdigest()
    return "0" * 64


class RuntimeEvidenceIndex:
    """In-memory exact-match index over authentic, runtime-safe evidence records."""

    def __init__(
        self,
        catalog_path: Optional[str] = None,
        records: Optional[List[Dict[str, Any]]] = None,
        max_matches_per_obs: int = 10,
    ) -> None:
        self.max_matches_per_obs = max_matches_per_obs
        self.catalog_path = catalog_path
        self.artifact_sha256: str = ""
        self.sources_used: Set[str] = set()

        self._safe_type_value_index: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
        self._safe_value_index: Dict[str, List[Dict[str, Any]]] = {}
        self._unsafe_type_value_index: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
        self._unsafe_value_index: Dict[str, List[Dict[str, Any]]] = {}

        self.records_indexed: int = 0
        self.unsafe_records_isolated: int = 0
        self.runtime_unsafe_matches_rejected: int = 0

        if records is not None:
            self.artifact_sha256 = compute_artifact_sha256(in_memory_data=records)
            self._build_index(records)
        elif catalog_path is not None:
            self._load_and_build(catalog_path)

    def _load_and_build(self, catalog_path: str) -> None:
        path = Path(catalog_path)
        if not path.is_file():
            self.artifact_sha256 = compute_artifact_sha256(path_str=catalog_path)
            return
        self.artifact_sha256 = compute_artifact_sha256(path_str=catalog_path)
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)

        if isinstance(data, dict):
            records = data.get("records", [])
        elif isinstance(data, list):
            records = data
        else:
            records = []
        self._build_index(records)

    def _build_index(self, records: List[Dict[str, Any]]) -> None:
        if not self.artifact_sha256:
            self.artifact_sha256 = compute_artifact_sha256(in_memory_data=records)

        for r in records:
            if not isinstance(r, dict):
                continue
            norm_val = (r.get("normalized_value") or "").strip()
            raw_val = (r.get("raw_value") or "").strip()
            meta = r.get("metadata") or {}
            itype = normalize_indicator_type(meta.get("indicator_type"))
            if not itype and r.get("evidence_type") == "attack_mapping":
                itype = "attack_technique_id"

            is_safe = is_runtime_safe_evidence(r)

            if is_safe:
                self.records_indexed += 1
                src = r.get("source")
                if src:
                    self.sources_used.add(str(src))
                if norm_val:
                    if itype:
                        self._safe_type_value_index.setdefault((itype, norm_val), []).append(r)
                    self._safe_value_index.setdefault(norm_val, []).append(r)
                if raw_val and raw_val != norm_val:
                    if itype:
                        self._safe_type_value_index.setdefault((itype, raw_val), []).append(r)
                    self._safe_value_index.setdefault(raw_val, []).append(r)
            else:
                self.unsafe_records_isolated += 1
                if norm_val:
                    if itype:
                        self._unsafe_type_value_index.setdefault((itype, norm_val), []).append(r)
                    self._unsafe_value_index.setdefault(norm_val, []).append(r)
                if raw_val and raw_val != norm_val:
                    if itype:
                        self._unsafe_type_value_index.setdefault((itype, raw_val), []).append(r)
                    self._unsafe_value_index.setdefault(raw_val, []).append(r)

    def lookup(
        self, obs: NormalizedObservable
    ) -> Tuple[List[GroundedEvidenceReference], int]:
        """Lookup runtime-safe evidence matching an observable.

        Returns:
            Tuple of (grounded_references, rejected_unsafe_count).
        """
        norm_val = obs.normalized_value.strip()
        raw_val = obs.raw_value.strip()
        obs_type = obs.type.strip().lower()

        # 1. Audit check against isolated benchmark records (never returned)
        unsafe_matches: List[Dict[str, Any]] = []
        if (obs_type, norm_val) in self._unsafe_type_value_index:
            unsafe_matches.extend(self._unsafe_type_value_index[(obs_type, norm_val)])
        elif norm_val in self._unsafe_value_index:
            unsafe_matches.extend(self._unsafe_value_index[norm_val])

        rejected_count = len(unsafe_matches)
        if rejected_count > 0:
            self.runtime_unsafe_matches_rejected += rejected_count

        # 2. Match against runtime safe index
        matched_records: List[Dict[str, Any]] = []
        if (obs_type, norm_val) in self._safe_type_value_index:
            matched_records.extend(self._safe_type_value_index[(obs_type, norm_val)])
        elif (obs_type, raw_val) in self._safe_type_value_index:
            matched_records.extend(self._safe_type_value_index[(obs_type, raw_val)])
        elif norm_val in self._safe_value_index:
            # Fallback to value index if compatible
            candidates = self._safe_value_index[norm_val]
            for cand in candidates:
                cand_meta = cand.get("metadata") or {}
                cand_itype = normalize_indicator_type(cand_meta.get("indicator_type"))
                if not cand_itype or cand_itype == obs_type:
                    matched_records.append(cand)

        # Deduplicate matched records by evidence_id
        seen_ids: Set[str] = set()
        deduped_records: List[Dict[str, Any]] = []
        for r in matched_records:
            eid = r.get("evidence_id")
            if eid and eid not in seen_ids:
                seen_ids.add(eid)
                deduped_records.append(r)

        # Truncate to budget
        deduped_records = deduped_records[: self.max_matches_per_obs]

        references: List[GroundedEvidenceReference] = []
        # Pre-compute source family representation counts for this observable
        family_counts: Dict[str, int] = {}
        for r in deduped_records:
            if not is_runtime_safe_evidence(r):
                continue
            prov = r.get("provenance") or {}
            source_col = prov.get("source_collection") or r.get("source") or "unknown"
            src_str = (str(source_col) + " " + str(r.get("source", ""))).lower()
            if "digitalside" in src_str:
                fam = "digitalside"
            elif "cti_realm" in src_str:
                fam = "cti_realm"
            elif "attack" in src_str or "mitre" in src_str:
                fam = "mitre_attack"
            else:
                fam = str(source_col)
            family_counts[fam] = family_counts.get(fam, 0) + 1

        for r in deduped_records:
            # Double check runtime safety invariant
            if not is_runtime_safe_evidence(r):
                continue
            prov = r.get("provenance") or {}
            source_col = prov.get("source_collection") or r.get("source") or "unknown"
            src_str = (str(source_col) + " " + str(r.get("source", ""))).lower()
            if "digitalside" in src_str:
                source_family = "digitalside"
            elif "cti_realm" in src_str:
                source_family = "cti_realm"
            elif "attack" in src_str or "mitre" in src_str:
                source_family = "mitre_attack"
            else:
                source_family = str(source_col)

            r_norm = r.get("normalized_value")
            match_type = "exact_normalized_value" if r_norm == norm_val else "exact_raw_value"
            correlation_group_id = f"{source_family}:{norm_val}"
            rep_count = family_counts.get(source_family, 1)

            ref = GroundedEvidenceReference(
                observable_value=norm_val,
                observable_type=obs.type,
                evidence_id=r["evidence_id"],
                evidence_role=r["evidence_role"],
                match_type=match_type,
                source_collection=source_col,
                source_family=source_family,
                correlation_group_id=correlation_group_id,
                representation_count=rep_count,
                metadata={
                    "confidence": r.get("confidence", 1.0),
                    "evidence_type": r.get("evidence_type"),
                    "source_family": source_family,
                    "correlation_group_id": correlation_group_id,
                    "representation_count": rep_count,
                },
            )
            references.append(ref)

        references.sort(key=lambda x: x.evidence_id)
        return references, rejected_count

