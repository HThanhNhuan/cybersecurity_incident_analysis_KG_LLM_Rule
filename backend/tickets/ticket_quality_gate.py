"""Deterministic Ticket Quality Gate and Diagnostic Evaluator for ST-1."""

from typing import Any, Dict, List, Optional
from backend.tickets.st1_config import SecurityTicketConfig
from backend.tickets.ticket_models import (
    NormalizedObservable,
    QualityStatus,
    TicketQualityReport,
)


class TicketQualityGate:
    """Evaluates ticket completeness, observable validity, content signal, and gate status."""

    def __init__(self, config: Optional[SecurityTicketConfig] = None) -> None:
        self.config = config or SecurityTicketConfig()

    def evaluate(
        self,
        sanitized_title: str,
        sanitized_text: str,
        source_url: Optional[str],
        analyst_note: Optional[str],
        valid_observables: List[NormalizedObservable],
        rejected_observables: List[Dict[str, Any]],
        duplicate_count: int,
        ingestion_source: str,
        raw_content_hash: str,
        captured_at_present: bool,
        observable_candidates_truncated: int = 0,
        pre_extraction_truncation_count: int = 0,
    ) -> TicketQualityReport:
        """Execute deterministic quality rules and calculate explainable diagnostic quality scores."""
        warnings: List[str] = []
        errors: List[str] = []

        combined_text = f"{sanitized_title} {sanitized_text} {analyst_note or ''}".strip()
        text_len = len(combined_text)

        valid_count = len(valid_observables)
        invalid_count = len(rejected_observables)
        total_candidates = valid_count + invalid_count

        # -------------------------------------------------------------
        # 1. Usable Signal Detection
        # -------------------------------------------------------------
        has_valid_observables = valid_count > 0
        has_meaningful_narrative = text_len >= self.config.min_narrative_length
        has_attack_or_cve = any(o.type in ("attack_technique_id", "cve") for o in valid_observables)

        has_usable_signal = has_valid_observables or has_meaningful_narrative or has_attack_or_cve

        # -------------------------------------------------------------
        # 2. Rule-Based Gate Decision
        # -------------------------------------------------------------
        # REJECT conditions
        if text_len == 0 and valid_count == 0 and not source_url:
            errors.append("Completely empty input: no title, narrative text, source URL, or valid observables.")
            status = QualityStatus.REJECT

        elif text_len < self.config.min_reject_length and valid_count == 0:
            errors.append(
                f"Insufficient analysis signal: text length ({text_len} chars) is below minimum threshold ({self.config.min_reject_length}) and zero valid observables were found."
            )
            status = QualityStatus.REJECT

        elif not has_usable_signal:
            errors.append("No usable analysis signal: ticket contains only rejected noise tokens.")
            status = QualityStatus.REJECT

        else:
            # Ticket has usable signal: decide between PASS and PASS_WITH_WARNINGS
            is_warning = False

            if valid_count == 0 and has_meaningful_narrative:
                warnings.append("Ticket contains behavioral security narrative but no technical network/file observables were extracted.")
                is_warning = True

            if invalid_count > 0:
                warnings.append(f"{invalid_count} candidate observable(s) were malformed or rejected during normalization.")
                is_warning = True

            if source_url and not any(o.type == "url" for o in valid_observables):
                # If source URL was provided but rejected/dropped
                warnings.append("Source URL was provided but could not be validated as a canonical URL observable.")
                is_warning = True

            if observable_candidates_truncated > 0:
                warnings.append(
                    f"Observable candidate budget exceeded: truncated {observable_candidates_truncated} candidate(s) "
                    f"beyond limit of {self.config.max_observables_per_ticket}."
                )
                is_warning = True

            if pre_extraction_truncation_count > 0:
                warnings.append(
                    f"Pre-extraction resource limit exceeded: {pre_extraction_truncation_count} input field(s) were truncated prior to observable extraction."
                )
                is_warning = True

            status = QualityStatus.PASS_WITH_WARNINGS if is_warning else QualityStatus.PASS

        quality_gate_passed = status in (QualityStatus.PASS, QualityStatus.PASS_WITH_WARNINGS)

        # -------------------------------------------------------------
        # 3. Diagnostic Component Scores [0.0, 1.0]
        # -------------------------------------------------------------
        # Completeness
        c_score = 0.0
        if sanitized_title:
            c_score += 0.25
        if text_len >= self.config.min_narrative_length:
            c_score += 0.35
        elif text_len > 0:
            c_score += 0.15
        if valid_count > 0:
            c_score += 0.25
        if source_url:
            c_score += 0.15
        completeness_score = min(1.0, c_score)

        # Observable Validity
        if total_candidates == 0:
            # Neutral if ticket is purely narrative
            observable_validity_score = 0.50 if has_meaningful_narrative else 0.0
        else:
            observable_validity_score = valid_count / float(total_candidates)

        # Content Signal
        base_signal = min(1.0, text_len / 200.0) * 0.70
        bonus_signal = 0.30 if (valid_count > 0 or has_attack_or_cve) else 0.0
        content_signal_score = min(1.0, base_signal + bonus_signal)

        # Provenance Completeness
        prov_score = 0.0
        if ingestion_source:
            prov_score += 0.40
        if raw_content_hash:
            prov_score += 0.30
        if captured_at_present:
            prov_score += 0.30
        provenance_completeness = min(1.0, prov_score)

        # Overall composite score
        w = self.config.quality_weights
        composite_score = (
            w.get("completeness", 0.25) * completeness_score
            + w.get("observable_validity", 0.35) * observable_validity_score
            + w.get("content_signal", 0.25) * content_signal_score
            + w.get("provenance", 0.15) * provenance_completeness
        )
        quality_score = max(0.0, min(1.0, round(composite_score, 4)))

        return TicketQualityReport(
            status=status,
            quality_score=quality_score,
            completeness_score=round(completeness_score, 4),
            observable_validity_score=round(observable_validity_score, 4),
            content_signal_score=round(content_signal_score, 4),
            provenance_completeness=round(provenance_completeness, 4),
            valid_observable_count=valid_count,
            invalid_observable_count=invalid_count,
            duplicate_observable_count=duplicate_count,
            observable_candidates_truncated=observable_candidates_truncated,
            pre_extraction_truncation_count=pre_extraction_truncation_count,
            warnings=warnings,
            errors=errors,
            rejected_observables=rejected_observables,
            quality_gate_passed=quality_gate_passed,
        )

