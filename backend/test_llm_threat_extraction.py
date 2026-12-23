"""
Test script for LLM threat knowledge extraction from CTI reports.
Verifies prompt building, MockLLMClient execution, Pydantic validation, and structured extraction.
"""

import sys
from pathlib import Path

# Add project root to sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend.models.cti_extraction import CTIExtractionResult
from backend.services.cti_realm_loader import CTIRealmLoader
from backend.services.llm_prompt_builder import LLMPromptBuilder
from backend.services.llm_threat_extraction_service import (
    LLMThreatExtractionService,
    MockLLMClient,
)


def test_llm_threat_extraction():
    # 1. Load real report from CTI-REALM
    loader = CTIRealmLoader()
    report = loader.get_report_by_id("2")
    assert report is not None, "Report ID 2 not found in CTI-REALM dataset"
    print(f"[*] Loaded Real CTI Report: [ID {report.id}] {report.title[:60]}...")

    # 2. Build extraction prompt
    prompt_builder = LLMPromptBuilder()
    prompt = prompt_builder.build_cti_extraction_prompt(report)
    assert f"Report ID: {report.id}" in prompt
    assert "evidence_source" in prompt
    print(f"[*] Prompt built successfully ({len(prompt)} chars).")

    # 3. Initialize MockLLMClient and Extraction Service
    mock_client = MockLLMClient()
    service = LLMThreatExtractionService(
        llm_client=mock_client, prompt_builder=prompt_builder
    )

    # 4. Perform extraction & Pydantic validation
    result: CTIExtractionResult = service.extract(report)

    # 5. Assertions
    assert isinstance(result, CTIExtractionResult)
    assert result.report_id == "2"
    assert len(result.claims) >= 1, "Expected at least 1 LLMClaim"
    assert len(result.mitre_mappings) >= 1, "Expected at least 1 MITREMapping"
    assert len(result.extracted_iocs) >= 1, "Expected at least 1 IOCItem"

    # Verify that every claim has a valid evidence_source
    for claim in result.claims:
        assert claim.evidence_source is not None and len(claim.evidence_source.strip()) > 0
        assert claim.subject != ""
        assert claim.relation != ""
        assert claim.object != ""

    # 6. Pretty print extraction results
    print("\n" + "=" * 60)
    print("=== STRUCTURED CTI EXTRACTION RESULT ===")
    print("=" * 60)
    print(f"Report ID:    {result.report_id}")
    print(f"Report Title: {result.report_title}")

    print(f"\n--- EXTRACTED RELATIONAL CLAIMS ({len(result.claims)}) ---")
    for idx, claim in enumerate(result.claims, start=1):
        print(f"Claim #{idx} [{claim.claim_id}] ({claim.claim_type}):")
        print(f"  ({claim.subject}) -[{claim.relation}]-> ({claim.object})")
        print(f"  Confidence:      {claim.confidence}")
        print(f"  Evidence Source: \"{claim.evidence_source}\"")
        print()

    print(f"--- MITRE ATT&CK MAPPINGS ({len(result.mitre_mappings)}) ---")
    for idx, mitre in enumerate(result.mitre_mappings, start=1):
        print(f"Mapping #{idx}:")
        print(f"  Technique:  {mitre.technique_id} - {mitre.technique_name}")
        print(f"  Tactic:     {mitre.tactic_id} ({mitre.tactic_name})")
        print(f"  Confidence: {mitre.confidence}")
        print()

    print(f"--- EXTRACTED IOCS ({len(result.extracted_iocs)}) ---")
    for idx, ioc in enumerate(result.extracted_iocs, start=1):
        print(f"IoC #{idx}:")
        print(f"  Type:       {ioc.type.value}")
        print(f"  Value:      {ioc.value}")
        print(f"  Source:     {ioc.extraction_source}")
        print(f"  Confidence: {ioc.confidence}")
        print(f"  Tags:       {ioc.tags}")
        print()

    # 7. Test code block fence stripping behavior
    markdown_wrapped_response = f"```json\n{mock_client.generate(prompt)}\n```"
    wrapped_client = MockLLMClient(canned_responses={"test_wrap": markdown_wrapped_response})
    wrapped_service = LLMThreatExtractionService(llm_client=wrapped_client)
    # create dummy report to trigger canned response
    dummy_report = report.model_copy()
    dummy_report.title = "test_wrap"
    wrapped_result = wrapped_service.extract(dummy_report)
    assert len(wrapped_result.claims) >= 1
    print("[*] Markdown fence stripping verified successfully.")

    print("\n=== TEST PASSED SUCCESSFULLY ===")


if __name__ == "__main__":
    test_llm_threat_extraction()

