"""
Test script for MultiSourceDataProfiler.
Executes complete profiling across real-world datasets:
1. CTI-REALM reports
2. MITRE ATT&CK Enterprise STIX
3. DigitalSide Threat-Intel feeds
Generates outputs/data_quality_report.json and outputs/data_quality_report.txt.
"""

import json
import sys
from pathlib import Path

# Add project root to sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend.analysis.multisource_data_profiler import MultiSourceDataProfiler


def test_multisource_data_profiler():
    profiler = MultiSourceDataProfiler()

    print("[*] Executing real-data profiling across all 3 threat intelligence sources...")
    report = profiler.generate_report()

    # 1. Validate CTI-REALM Profiling
    cti = report["datasets"]["cti_realm"]
    assert cti["report_count"] == 37, f"Expected 37 reports, got {cti['report_count']}"
    assert cti["content_length"]["total_chars"] > 500_000
    assert cti["extracted_indicators"]["cve_count"] >= 3
    assert "CVE-2021-25742" in cti["extracted_indicators"]["cves"]
    assert "T1036.003" in cti["extracted_indicators"]["techniques"]
    print(f"[+] CTI-REALM: {cti['report_count']} reports, {cti['extracted_indicators']['technique_count']} techniques, {cti['extracted_indicators']['cve_count']} CVEs.")

    # 2. Validate MITRE ATT&CK STIX Profiling
    m = report["datasets"]["mitre_attack"]
    assert m["total_objects"] > 25_000
    assert m["attack_pattern_metrics"]["total_active_attack_patterns"] == 709
    assert m["threat_entities"]["intrusion_set_count"] == 185
    assert m["threat_entities"]["tactic_count"] == 15

    # Check targeted inspections
    inspections = m["targeted_raw_stix_inspections"]
    assert "TA0005" in inspections
    assert inspections["TA0005"]["name"] == "Stealth"
    assert inspections["TA0005"]["x_mitre_shortname"] == "stealth"

    assert "T1036" in inspections
    assert inspections["T1036"]["name"] == "Masquerading"

    assert "T1036.003" in inspections
    assert inspections["T1036.003"]["name"] == "Rename Legitimate Utilities"
    print(f"[+] MITRE ATT&CK: {m['total_objects']} objects, {m['attack_pattern_metrics']['total_active_attack_patterns']} attack patterns, TA0005 verified.")

    # 3. Validate DigitalSide Profiling
    ds = report["datasets"]["digitalside"]
    assert ds["file_count"] >= 1000
    assert ds["total_rows_parsed"] > 80_000
    assert ds["indicator_counts"]["ipv4"]["unique"] > 20_000
    assert ds["indicator_counts"]["url"]["unique"] > 30_000
    assert ds["indicator_counts"]["md5"]["unique"] > 2_000
    assert ds["data_quality"]["total_duplicate_ioc_count"] > 1_000
    print(f"[+] DigitalSide: {ds['file_count']} files, {ds['total_rows_parsed']} rows, {ds['indicator_counts']['ipv4']['unique']} unique IPs, {ds['data_quality']['total_duplicate_ioc_count']} duplicate IoCs.")

    # 4. Validate Cross-Source Analysis
    cs = report["cross_source_analysis"]
    grounding = cs["mitre_technique_grounding"]
    assert grounding["verified_in_enterprise_matrix"] == 47
    assert grounding["unverified_in_enterprise_matrix"]["count"] == 2
    assert "T1453" in grounding["unverified_in_enterprise_matrix"]["techniques"]
    assert "T1453.002" in grounding["unverified_in_enterprise_matrix"]["techniques"]

    actor_mentions = cs["threat_entity_mentions_in_cti_realm"]
    assert actor_mentions["matched_mitre_intrusion_sets_count"] >= 50
    assert "TeamTNT" in actor_mentions["matched_intrusion_sets"] or any(
        "teamtnt" in a.lower() for a in actor_mentions["matched_intrusion_sets"]
    )
    print(f"[+] Cross-Source Grounding: 47/49 techniques verified in Enterprise STIX, {actor_mentions['matched_mitre_intrusion_sets_count']} MITRE threat groups mentioned in CTI text.")

    # 5. Validate Output Artifacts
    out_dir = Path(__file__).resolve().parent.parent / "outputs"
    json_path = out_dir / "data_quality_report.json"
    txt_path = out_dir / "data_quality_report.txt"

    assert json_path.exists() and json_path.stat().st_size > 1000
    assert txt_path.exists() and txt_path.stat().st_size > 500

    print(f"[+] Generated Output Artifacts:")
    print(f"    - JSON: {json_path} ({json_path.stat().st_size:,} bytes)")
    print(f"    - Text: {txt_path} ({txt_path.stat().st_size:,} bytes)")

    # Print Text Report Preview
    with open(txt_path, "r", encoding="utf-8") as tf:
        print("\n" + tf.read()[:2500] + "\n... [truncated for preview]")

    print("\n=== DATA PROFILER TEST PASSED SUCCESSFULLY ===")


if __name__ == "__main__":
    test_multisource_data_profiler()
