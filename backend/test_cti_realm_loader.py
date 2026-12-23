"""
Test script for CTIRealmLoader service.
Verifies loading 37 CTI reports, querying by ID, and keyword searching.
"""

import sys
from pathlib import Path

# Add project root to sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend.services.cti_realm_loader import CTIRealmLoader


def test_cti_realm_loader():
    loader = CTIRealmLoader()

    # 1. Load reports and verify count == 37
    reports = loader.load_reports()
    total_count = loader.count()
    print(f"[*] Total reports loaded: {total_count}")
    assert total_count == 37, f"Expected 37 reports, got {total_count}"
    assert len(reports) == 37, f"Expected 37 reports in list, got {len(reports)}"

    # 2. Get 1 report by ID
    target_id = "1"
    report = loader.get_report_by_id(target_id)
    assert report is not None, f"Report with id '{target_id}' not found"
    assert str(report.id) == target_id

    print("\n=== RETRIEVED REPORT BY ID ===")
    print(f"ID: {report.id}")
    print(f"Title: {report.title}")
    print(f"Link: {report.link}")
    print(f"Tags: {report.tags}")
    print(f"Content length: {len(report.content)} chars")
    print(f"Content preview (first 300 chars):\n{report.content[:300]}...")

    # 3. Search by keyword
    search_term = "kubernetes"
    search_results = loader.search_by_keyword(search_term)
    print(f"\n=== SEARCH BY KEYWORD: '{search_term}' ===")
    print(f"Found {len(search_results)} matching reports.")
    assert len(search_results) > 0, f"Expected matches for keyword '{search_term}', found none."

    for idx, res in enumerate(search_results[:3], start=1):
        print(f"  {idx}. [ID {res.id}] {res.title} (Tags: {res.tags[:3]}...)")

    print("\n=== TEST PASSED SUCCESSFULLY ===")


if __name__ == "__main__":
    test_cti_realm_loader()

