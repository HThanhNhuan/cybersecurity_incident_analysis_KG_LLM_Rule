"""
Test script for EvidenceVerificationService.
Verifies candidate LLM claims against CTI report evidence and local MITRE ATT&CK STIX data.
Tests 4 distinct scenarios:
  Case 1: Grounded evidence + valid ATT&CK technique -> SUPPORTED
  Case 2: Ungrounded / hallucinated evidence -> NOT SUPPORTED (UNVERIFIABLE)
  Case 3: Fake MITRE technique ID (e.g., T9999) -> Detected invalid, NOT SUPPORTED
  Case 4: Inconsistent/self-referential entity relation -> NOT SUPPORTED
"""

import sys
from pathlib import Path

# Add project root to sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend.models.cti_extraction import CTIExtractionResult
from backend.models.security_ticket import (
    LLMClaim,
    VerificationStatus,
)
from backend.services.cti_realm_loader import CTIRealmLoader
from backend.services.evidence_verification_service import EvidenceVerificationService
from backend.services.llm_threat_extraction_service import (
    LLMThreatExtractionService,
    MockLLMClient,
)
from backend.services.mitre_attack_service import MITREAttackService


def test_evidence_verification():
    # 1. Load real report (Report ID 2)
    loader = CTIRealmLoader()
    report = loader.get_report_by_id("2")
    assert report is not None, "Report ID 2 not found in CTI-REALM dataset"
    print(f"[*] Loaded CTI Report: [ID {report.id}] {report.title[:60]}...")

    # 2. Initialize MITRE service and Verification Service
    mitre_service = MITREAttackService()
    verification_service = EvidenceVerificationService(mitre_service=mitre_service)

    # -------------------------------------------------------------
    # Case 1: Grounded evidence + Valid ATT&CK technique -> SUPPORTED
    # -------------------------------------------------------------
    claim_1 = LLMClaim(
        claim_id="CASE-1",
        claim_type="technique_usage",
        subject="TeamTNT",
        relation="uses_technique",
        object="T1036.003",
        confidence=0.95,  # Note: confidence is ignored during verification
        evidence_source="The attacker tried to find and rename system utilities to evade signature-based detection.",
    )
    res_1 = verification_service.verify_claim(claim_1, report)
    print_case_result(1, claim_1, res_1)
    assert res_1.status == VerificationStatus.SUPPORTED, f"Expected SUPPORTED, got {res_1.status}"
    assert res_1.support_score >= 0.8, f"Expected score >= 0.8, got {res_1.support_score}"

    # -------------------------------------------------------------
    # Case 2: Ungrounded / Hallucinated evidence -> NOT SUPPORTED
    # -------------------------------------------------------------
    claim_2 = LLMClaim(
        claim_id="CASE-2",
        claim_type="technique_usage",
        subject="TeamTNT",
        relation="uses_technique",
        object="T1036.003",
        confidence=0.99,
        evidence_source="The adversary deployed an experimental quantum supercomputer to crack RSA-4096 keys.",
    )
    res_2 = verification_service.verify_claim(claim_2, report)
    print_case_result(2, claim_2, res_2)
    assert res_2.status != VerificationStatus.SUPPORTED, "Expected NOT SUPPORTED for hallucinated evidence"
    assert "NOT found in the report" in res_2.explanation

    # -------------------------------------------------------------
    # Case 3: Fake MITRE technique ID (T9999) -> Invalid MITRE mapping
    # -------------------------------------------------------------
    claim_3 = LLMClaim(
        claim_id="CASE-3",
        claim_type="technique_usage",
        subject="TeamTNT",
        relation="uses_technique",
        object="T9999",
        confidence=0.90,
        evidence_source="The attacker tried to find and rename system utilities to evade signature-based detection.",
    )
    res_3 = verification_service.verify_claim(claim_3, report)
    print_case_result(3, claim_3, res_3)
    assert res_3.status != VerificationStatus.SUPPORTED, "Expected NOT SUPPORTED for fake technique T9999"
    assert "does NOT exist in local ATT&CK matrix" in res_3.explanation

    # -------------------------------------------------------------
    # Case 4: Invalid / Self-referential entity relation -> NOT SUPPORTED
    # -------------------------------------------------------------
    claim_4 = LLMClaim(
        claim_id="CASE-4",
        claim_type="technique_usage",
        subject="TeamTNT",
        relation="uses_technique",
        object="TeamTNT",  # Asymmetric relation cannot have subject == object
        confidence=0.90,
        evidence_source="The attacker tried to find and rename system utilities to evade signature-based detection.",
    )
    res_4 = verification_service.verify_claim(claim_4, report)
    print_case_result(4, claim_4, res_4)
    assert res_4.status != VerificationStatus.SUPPORTED, "Expected NOT SUPPORTED for self-referential claim"
    assert "self-referential" in res_4.explanation

    # -------------------------------------------------------------
    # 5. Full pipeline integration with CTIExtractionResult
    # -------------------------------------------------------------
    extraction_service = LLMThreatExtractionService(llm_client=MockLLMClient())
    extraction_result: CTIExtractionResult = extraction_service.extract(report)
    verified_results = verification_service.verify_extraction(report, extraction_result)

    print("\n" + "=" * 60)
    print("=== FULL CTI EXTRACTION VERIFICATION RESULTS ===")
    print("=" * 60)
    assert len(verified_results) == len(extraction_result.claims)
    for idx, (claim, v_res) in enumerate(zip(extraction_result.claims, verified_results), start=1):
        print(f"Extraction Claim #{idx} [{claim.claim_id}]:")
        print(f"  Triple:        ({claim.subject}) -[{claim.relation}]-> ({claim.object})")
        print(f"  Support Score: {v_res.support_score}")
        print(f"  Status:        {v_res.status.value.upper()}")
        print(f"  Verifier:      {v_res.verifier}")
        print(f"  Explanation:   {v_res.explanation}")
        print()

    print("=== ALL 4 VERIFICATION TEST CASES PASSED SUCCESSFULLY ===")


def print_case_result(case_num: int, claim: LLMClaim, res):
    print("\n" + "-" * 50)
    print(f"=== TEST CASE {case_num}: {res.status.value.upper()} ===")
    print(f"Claim ID:       {claim.claim_id}")
    print(f"Triple:         ({claim.subject}) -[{claim.relation}]-> ({claim.object})")
    print(f"Evidence Source: \"{claim.evidence_source}\"")
    print(f"Support Score:  {res.support_score}")
    print(f"Status:         {res.status.value.upper()}")
    print(f"Verifier:       {res.verifier}")
    print(f"Explanation:    {res.explanation}")


if __name__ == "__main__":
    test_evidence_verification()

