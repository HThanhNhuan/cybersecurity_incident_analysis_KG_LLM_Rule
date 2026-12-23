"""Ticket Ingestion Service for ST-1: Ingests raw security tickets, sanitizes, extracts, normalizes, and gates quality."""

from datetime import datetime, timezone
import hashlib
import re
from typing import Any, Dict, List, Optional, Tuple
import uuid
from urllib.parse import urlparse

from backend.models.security_ticket import TicketSeverity
from backend.tickets.observable_extractor import ObservableExtractor, RawCandidateObservable
from backend.tickets.observable_normalizer import ObservableNormalizer
from backend.tickets.st1_config import SecurityTicketConfig
from backend.tickets.ticket_models import (
    IngestionProvenance,
    NormalizedObservable,
    NormalizedSecurityTicket,
    QualityStatus,
    RawSecurityTicketInput,
    TicketQualityReport,
)
from backend.tickets.ticket_quality_gate import TicketQualityGate


# Dedicated UUIDv5 namespace for ST-1 Security Tickets
ST1_TICKET_NAMESPACE = uuid.uuid5(uuid.NAMESPACE_DNS, "thesis.cti.ticket")


class TicketIngestionService:
    """Orchestrates ingestion, sanitization, observable extraction, normalization, and quality validation."""

    def __init__(
        self,
        config: Optional[SecurityTicketConfig] = None,
        extractor: Optional[ObservableExtractor] = None,
        normalizer: Optional[ObservableNormalizer] = None,
        quality_gate: Optional[TicketQualityGate] = None,
    ) -> None:
        self.config = config or SecurityTicketConfig()
        self.extractor = extractor or ObservableExtractor(config=self.config)
        self.normalizer = normalizer or ObservableNormalizer()
        self.quality_gate = quality_gate or TicketQualityGate(config=self.config)

    @classmethod
    def sanitize_text(cls, text: Optional[str], max_length: int = 65536) -> str:
        """Sanitize raw text defensively without destroying security syntax or narrative meaning."""
        if not text:
            return ""

        # 1. Strip null bytes and non-printable control characters (except newline, tab)
        cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", text)

        # 2. Strip HTML tags deterministically if present (DATA boundary: no HTML execution)
        if "<" in cleaned and ">" in cleaned:
            cleaned = re.sub(r"<[^>]+>", " ", cleaned)

        # 3. Normalize newlines (\r\n -> \n) and collapse excessive consecutive blank lines
        cleaned = cleaned.replace("\r\n", "\n").replace("\r", "\n")
        cleaned = re.sub(r"\n{3,}", "\n\n", cleaned)

        # 4. Collapse consecutive horizontal whitespace (spaces, tabs) while preserving lines
        lines = [re.sub(r"[ \t]+", " ", line).strip() for line in cleaned.split("\n")]
        cleaned = "\n".join(lines).strip()

        # 5. Cap to maximum length
        if len(cleaned) > max_length:
            cleaned = cleaned[:max_length].strip()

        return cleaned

    @classmethod
    def compute_raw_content_hash(cls, raw_input: RawSecurityTicketInput) -> str:
        """Compute stable SHA-256 digest of raw verbatim input fields."""
        components = [
            str(raw_input.source or ""),
            str(raw_input.source_url or ""),
            str(raw_input.page_title or ""),
            str(raw_input.raw_text or ""),
            str(raw_input.analyst_note or ""),
        ]
        if raw_input.submitted_observables:
            for so in raw_input.submitted_observables:
                components.append(f"{so.type}:{so.value}")

        raw_str = "|".join(components)
        return hashlib.sha256(raw_str.encode("utf-8")).hexdigest()

    @classmethod
    def generate_ticket_id(
        cls,
        source: str,
        source_url: Optional[str],
        title: str,
        text: str,
        sorted_observable_keys: List[str],
        captured_at: Optional[datetime] = None,
        include_captured_at: bool = False,
    ) -> str:
        """Generate deterministic UUIDv5 ticket identifier based on canonical content fingerprint."""
        fingerprint_parts = [
            source.strip().lower(),
            (source_url or "").strip().lower(),
            title.strip(),
            text.strip()[:500],  # Content anchor
            ":".join(sorted(sorted_observable_keys)),
        ]
        if include_captured_at and captured_at:
            fingerprint_parts.append(captured_at.isoformat())

        fingerprint = "|".join(fingerprint_parts)
        return str(uuid.uuid5(ST1_TICKET_NAMESPACE, fingerprint))

    def ingest(self, raw_input: RawSecurityTicketInput) -> NormalizedSecurityTicket:
        """Execute deterministic ingestion pipeline from RawSecurityTicketInput to NormalizedSecurityTicket."""
        # 1. Provenance capture: raw content hash & timestamps (full verbatim raw input)
        raw_content_hash = self.compute_raw_content_hash(raw_input)
        source_captured_at = raw_input.captured_at  # Preserved as source timestamp only (may be None)
        ingested_at = datetime.now(timezone.utc)    # Backend ingestion processing timestamp
        created_at = source_captured_at or ingested_at  # Historical backward-compatible alias

        # 2. Pre-extraction resource boundary calculation & bounded view construction
        raw_text_truncated = bool(
            raw_input.raw_text and len(raw_input.raw_text) > self.config.max_raw_text_length
        )
        title_truncated = bool(
            raw_input.page_title and len(raw_input.page_title) > self.config.max_title_length
        )
        note_truncated = bool(
            raw_input.analyst_note and len(raw_input.analyst_note) > self.config.max_analyst_note_length
        )
        url_truncated = bool(
            raw_input.source_url and len(raw_input.source_url) > self.config.max_source_url_length
        )
        submitted_obs_total = len(raw_input.submitted_observables or [])
        submitted_obs_truncated = max(0, submitted_obs_total - self.config.max_submitted_observables)

        pre_extraction_truncation_count = (
            (1 if raw_text_truncated else 0)
            + (1 if title_truncated else 0)
            + (1 if note_truncated else 0)
            + (1 if url_truncated else 0)
            + (1 if submitted_obs_truncated > 0 else 0)
        )

        bounded_raw_input = raw_input.model_copy(
            update={
                "page_title": raw_input.page_title[: self.config.max_title_length] if raw_input.page_title else None,
                "raw_text": raw_input.raw_text[: self.config.max_raw_text_length] if raw_input.raw_text else None,
                "analyst_note": raw_input.analyst_note[: self.config.max_analyst_note_length] if raw_input.analyst_note else None,
                "source_url": raw_input.source_url[: self.config.max_source_url_length] if raw_input.source_url else None,
                "submitted_observables": (raw_input.submitted_observables or [])[: self.config.max_submitted_observables],
            }
        )

        # 3. Text sanitization (from bounded strings)
        sanitized_title = self.sanitize_text(bounded_raw_input.page_title, max_length=self.config.max_title_length)
        sanitized_text = self.sanitize_text(bounded_raw_input.raw_text, max_length=self.config.max_raw_text_length)
        sanitized_analyst_note = self.sanitize_text(bounded_raw_input.analyst_note, max_length=self.config.max_analyst_note_length)

        # 4. Candidate observable extraction & budget enforcement
        # Runs on bounded verbatim prefix view, ensuring char_span matches raw prefix offsets
        candidates = self.extractor.extract_all(bounded_raw_input)
        observable_candidates_total = len(candidates)

        max_obs = self.config.max_observables_per_ticket
        if max_obs > 0 and observable_candidates_total > max_obs:
            observable_candidates_processed = max_obs
            observable_candidates_truncated = observable_candidates_total - max_obs
            candidates = candidates[:max_obs]
        else:
            observable_candidates_processed = observable_candidates_total
            observable_candidates_truncated = 0

        # 5. Normalization and validation
        valid_observables: List[NormalizedObservable] = []
        rejected_observables: List[Dict[str, Any]] = []

        normalized_source_url: Optional[str] = None
        derived_source_domain: Optional[str] = None

        for cand in candidates:
            norm_obs, derived_obs, reject_reason = self.normalizer.normalize_candidate(cand)
            if norm_obs is not None:
                valid_observables.append(norm_obs)
                # Check if this was the source URL
                if cand.extraction_source == "source_url" and norm_obs.type == "url":
                    normalized_source_url = norm_obs.normalized_value

                if derived_obs is not None:
                    valid_observables.append(derived_obs)
                    if cand.extraction_source == "source_url" and derived_obs.type == "domain":
                        derived_source_domain = derived_obs.normalized_value
            else:
                rejected_observables.append({
                    "claimed_type": cand.claimed_type,
                    "raw_value": cand.raw_value,
                    "extraction_source": cand.extraction_source,
                    "reason": reject_reason or "Unknown normalization failure",
                })

        # If source_url was provided directly, attempt to normalize it if not already captured
        if bounded_raw_input.source_url and not normalized_source_url:
            try:
                norm_u, derived_d, _ = self.normalizer.normalize_url(bounded_raw_input.source_url)
                normalized_source_url = norm_u
                if derived_d and not derived_source_domain:
                    derived_source_domain = derived_d
            except ValueError:
                pass

        # If source domain still not derived, but we have a source URL
        if normalized_source_url and not derived_source_domain:
            try:
                parsed_u = urlparse(normalized_source_url)
                host = parsed_u.hostname or parsed_u.netloc.split(":")[0]
                if host:
                    norm_d, _ = self.normalizer.normalize_domain(host)
                    derived_source_domain = norm_d
            except (ValueError, Exception):
                pass

        # 6. Observable deduplication (merges occurrences and provenance)
        deduped_observables, duplicate_count = self.normalizer.deduplicate(valid_observables)

        # 7. Quality Gate Evaluation
        quality_report = self.quality_gate.evaluate(
            sanitized_title=sanitized_title,
            sanitized_text=sanitized_text,
            source_url=normalized_source_url,
            analyst_note=sanitized_analyst_note,
            valid_observables=deduped_observables,
            rejected_observables=rejected_observables,
            duplicate_count=duplicate_count,
            ingestion_source=raw_input.source,
            raw_content_hash=raw_content_hash,
            captured_at_present=raw_input.captured_at is not None,
            observable_candidates_truncated=observable_candidates_truncated,
            pre_extraction_truncation_count=pre_extraction_truncation_count,
        )

        # 8. Deterministic ticket ID generation
        sorted_obs_keys = [f"{o.type}:{o.normalized_value}" for o in deduped_observables]
        ticket_id = self.generate_ticket_id(
            source=raw_input.source,
            source_url=normalized_source_url,
            title=sanitized_title,
            text=sanitized_text,
            sorted_observable_keys=sorted_obs_keys,
            captured_at=source_captured_at,
            include_captured_at=self.config.include_captured_at_in_fingerprint,
        )

        # 9. Ingestion Provenance Record
        ingestion_provenance = IngestionProvenance(
            ingestion_source=raw_input.source,
            source_url=normalized_source_url,
            captured_at=source_captured_at,
            ingested_at=ingested_at,
            parser_version=self.config.parser_version,
            normalization_version=self.config.normalization_version,
            raw_content_hash=raw_content_hash,
            submitted_observable_count=len(raw_input.submitted_observables or []),
            extracted_observable_count=observable_candidates_total,
            observable_candidates_total=observable_candidates_total,
            observable_candidates_processed=observable_candidates_processed,
            observable_candidates_truncated=observable_candidates_truncated,
            raw_text_extraction_truncated=raw_text_truncated,
            analyst_note_extraction_truncated=note_truncated,
            submitted_observables_truncated=submitted_obs_truncated,
            pre_extraction_truncation_count=pre_extraction_truncation_count,
        )

        # 10. Normalization metadata
        normalization_metadata = {
            "content_trust": self.config.content_trust_tag,
            "config_hash": self.config.compute_config_hash(),
            "duplicate_observables_collapsed": duplicate_count,
            "rejected_observables_count": len(rejected_observables),
            "refanged_observables_count": sum(
                any(a.startswith("refang_") for a in o.normalization_actions)
                for o in deduped_observables
            ),
            "normalized_observables_with_actions_count": sum(
                len(o.normalization_actions) > 0 for o in deduped_observables
            ),
            "observable_candidates_total": observable_candidates_total,
            "observable_candidates_processed": observable_candidates_processed,
            "observable_candidates_truncated": observable_candidates_truncated,
            "raw_text_extraction_truncated": raw_text_truncated,
            "analyst_note_extraction_truncated": note_truncated,
            "submitted_observables_truncated": submitted_obs_truncated,
            "pre_extraction_truncation_count": pre_extraction_truncation_count,
        }

        # 10. Assemble and return NormalizedSecurityTicket
        severity = raw_input.severity or TicketSeverity.INFO

        return NormalizedSecurityTicket(
            ticket_id=ticket_id,
            ingestion_source=raw_input.source,
            captured_at=source_captured_at,
            ingested_at=ingested_at,
            created_at=created_at,
            title=sanitized_title,
            description=sanitized_text,
            source_url=normalized_source_url,
            source_domain=derived_source_domain,
            analyst_note=sanitized_analyst_note,
            observables=deduped_observables,
            severity=severity,
            quality=quality_report,
            ingestion_provenance=ingestion_provenance,
            normalization_metadata=normalization_metadata,
        )

