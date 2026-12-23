from typing import List

from pydantic import BaseModel, Field, field_validator

from backend.models.security_ticket import IOCItem, LLMClaim, MITREMapping


class CTIExtractionResult(BaseModel):
    """Structured extraction output produced by LLM from a single CTI report."""

    report_id: str
    report_title: str
    claims: List[LLMClaim] = Field(default_factory=list)
    extracted_iocs: List[IOCItem] = Field(default_factory=list)
    mitre_mappings: List[MITREMapping] = Field(default_factory=list)

    @field_validator("claims")
    @classmethod
    def validate_claims_have_evidence(cls, claims: List[LLMClaim]) -> List[LLMClaim]:
        """Ensure every candidate claim contains a non-empty evidence excerpt from the report."""
        for claim in claims:
            if not claim.evidence_source or not claim.evidence_source.strip():
                raise ValueError(
                    f"Claim '{claim.claim_id}' must provide a non-empty 'evidence_source' from the CTI report."
                )
        return claims

