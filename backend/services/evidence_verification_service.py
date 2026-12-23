import re
from abc import ABC, abstractmethod
from typing import Dict, List, Optional, Set

from backend.models.cti_extraction import CTIExtractionResult
from backend.models.security_ticket import (
    LLMClaim,
    VerificationResult,
    VerificationStatus,
)
from backend.services.cti_realm_loader import CTIReport
from backend.services.mitre_attack_service import MITREAttackService

# Heuristic weights for rule_based_baseline_v1
WEIGHT_EVIDENCE_PRESENCE = 0.5
WEIGHT_MITRE_VALIDITY = 0.3
WEIGHT_CONSISTENCY = 0.2

TECHNIQUE_REGEX = re.compile(r"\b(T\d{4}(?:\.\d{3})?)\b", re.IGNORECASE)


def normalize_text(text: str) -> str:
    """Normalize text by stripping non-alphanumeric punctuation, collapsing whitespace and lowercase."""
    cleaned = re.sub(r"[^\w\s]", " ", text)
    return re.sub(r"\s+", " ", cleaned).strip().lower()


# --- Base Verifier Interface ---

class BaseClaimVerifier(ABC):
    """Abstract interface for claim verification engines (Rule-based, NLI, Cross-Encoder, KG)."""

    @abstractmethod
    def verify(
        self,
        claim: LLMClaim,
        report: CTIReport,
        extraction_result: Optional[CTIExtractionResult] = None,
    ) -> VerificationResult:
        """Verify an individual candidate LLM claim against report and ground truth."""
        pass


# --- Rule-Based Deterministic Baseline Verifier ---

class RuleBasedClaimVerifier(BaseClaimVerifier):
    """
    Deterministic baseline verifier evaluating:
    1. Evidence presence in CTI report (normalized substring search).
    2. MITRE ATT&CK technique and tactic validity against local STIX data.
    3. Structural and relational consistency (non-empty, non-self-referencing).
    """

    VERIFIER_NAME = "rule_based_baseline_v1"

    def __init__(self, mitre_service: Optional[MITREAttackService] = None):
        self.mitre_service = mitre_service or MITREAttackService()

    def verify(
        self,
        claim: LLMClaim,
        report: CTIReport,
        extraction_result: Optional[CTIExtractionResult] = None,
    ) -> VerificationResult:
        explanations: List[str] = []

        # -------------------------------------------------------------
        # 1. Structural & Relational Consistency Check (Max: 0.2)
        # -------------------------------------------------------------
        consistency_valid = True
        sub = (claim.subject or "").strip()
        rel = (claim.relation or "").strip()
        obj = (claim.object or "").strip()
        ev_source = (claim.evidence_source or "").strip()

        if not sub or not rel or not obj:
            consistency_valid = False
            explanations.append("Failed consistency: subject, relation, or object is empty.")
        elif sub.lower() == obj.lower() and rel.lower() not in {"equivalent_to", "alias_of", "same_as"}:
            consistency_valid = False
            explanations.append(f"Failed consistency: self-referential claim '{sub}' -[{rel}]-> '{obj}'.")

        if not ev_source:
            consistency_valid = False
            explanations.append("Failed consistency: evidence_source is empty.")

        consistency_score = WEIGHT_CONSISTENCY if consistency_valid else 0.0

        # -------------------------------------------------------------
        # 2. Evidence Presence Verification (Max: 0.5)
        # -------------------------------------------------------------
        evidence_found = False
        if ev_source:
            norm_report = normalize_text(report.content)
            norm_evidence = normalize_text(ev_source)
            if norm_evidence in norm_report:
                evidence_found = True
                explanations.append("Evidence quote verified directly within report text.")
            else:
                explanations.append("Evidence quote was NOT found in the report text.")
        else:
            explanations.append("No evidence quote provided.")

        evidence_score = WEIGHT_EVIDENCE_PRESENCE if evidence_found else 0.0

        # -------------------------------------------------------------
        # 3. MITRE ATT&CK Technique Verification (Max: 0.3)
        # -------------------------------------------------------------
        # Detect if this specific claim involves a MITRE technique ID (e.g., T1036.003)
        technique_id_match = TECHNIQUE_REGEX.search(obj) or TECHNIQUE_REGEX.search(sub)
        tech_id = technique_id_match.group(1).upper() if technique_id_match else None

        mitre_applicable = tech_id is not None
        mitre_valid = False

        if mitre_applicable:
            if self.mitre_service.technique_exists(tech_id):
                mitre_valid = True
                technique_meta = self.mitre_service.get_technique(tech_id)
                tactics = [t["name"] for t in technique_meta.get("tactics", [])]
                explanations.append(
                    f"MITRE technique '{tech_id}' ({technique_meta.get('name')}) verified in STIX data (Tactics: {tactics})."
                )
            else:
                explanations.append(
                    f"MITRE technique '{tech_id}' does NOT exist in local ATT&CK matrix."
                )

        # Calculate final normalized support score (0.0 to 1.0)
        # NOTE: LLM confidence is strictly ignored per requirement 14.
        if mitre_applicable:
            mitre_score = WEIGHT_MITRE_VALIDITY if mitre_valid else 0.0
            raw_score = evidence_score + mitre_score + consistency_score
            support_score = min(max(raw_score, 0.0), 1.0)
        else:
            # Re-normalize between evidence and consistency if MITRE is not applicable
            denom = WEIGHT_EVIDENCE_PRESENCE + WEIGHT_CONSISTENCY
            raw_score = (evidence_score + consistency_score) / denom
            support_score = min(max(raw_score, 0.0), 1.0)
            explanations.append("MITRE check N/A for this claim; score normalized across evidence & consistency.")

        # -------------------------------------------------------------
        # 4. Status Determination
        # -------------------------------------------------------------
        # Hard constraint: If evidence is missing, claim can NEVER be SUPPORTED
        if not evidence_found or not consistency_valid:
            status = VerificationStatus.UNVERIFIABLE
            if not evidence_found:
                explanations.append("Status UNVERIFIABLE: Missing or ungrounded evidence quote.")
        elif mitre_applicable and not mitre_valid:
            status = VerificationStatus.UNVERIFIABLE
            explanations.append(f"Status UNVERIFIABLE: Unrecognized technique '{tech_id}'.")
        elif support_score >= 0.8:
            status = VerificationStatus.SUPPORTED
            explanations.append(f"Status SUPPORTED: Claim satisfied all verification criteria (score={support_score:.2f}).")
        elif support_score <= 0.3:
            status = VerificationStatus.UNVERIFIABLE
            explanations.append(f"Status UNVERIFIABLE: Insufficient verification score ({support_score:.2f}).")
        else:
            status = VerificationStatus.UNVERIFIABLE

        return VerificationResult(
            claim_id=claim.claim_id,
            support_score=round(support_score, 2),
            status=status,
            verifier=self.VERIFIER_NAME,
            explanation=" | ".join(explanations),
        )


# --- High-Level Evidence Verification Service ---

class EvidenceVerificationService:
    """Orchestrates candidate claim verification across CTI reports and extraction results."""

    def __init__(
        self,
        verifier: Optional[BaseClaimVerifier] = None,
        mitre_service: Optional[MITREAttackService] = None,
    ):
        self.mitre_service = mitre_service or MITREAttackService()
        self.verifier = verifier or RuleBasedClaimVerifier(mitre_service=self.mitre_service)

    def verify_claim(
        self,
        claim: LLMClaim,
        report: CTIReport,
        extraction_result: Optional[CTIExtractionResult] = None,
    ) -> VerificationResult:
        """Verify a single claim."""
        return self.verifier.verify(claim, report, extraction_result)

    def verify_extraction(
        self,
        report: CTIReport,
        extraction_result: CTIExtractionResult,
    ) -> List[VerificationResult]:
        """Verify all candidate claims within a CTIExtractionResult."""
        results: List[VerificationResult] = []
        for claim in extraction_result.claims:
            res = self.verify_claim(claim, report, extraction_result)
            results.append(res)
        return results
