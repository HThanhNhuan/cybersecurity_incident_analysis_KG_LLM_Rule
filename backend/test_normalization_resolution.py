"""
Test script for NormalizationService and EntityResolutionService.
Verifies indicator normalization, deduplication, alias merging, and cross-type isolation.
"""

import sys
from pathlib import Path

# Add project root to sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend.models.normalized_entity import NormalizedEntity
from backend.services.entity_resolution_service import EntityResolutionService
from backend.services.normalization_service import NormalizationService


def test_normalization_and_resolution():
    norm = NormalizationService()
    resolver = EntityResolutionService(normalization_service=norm)

    print("=" * 60)
    print("=== PART 1: NORMALIZATION SERVICE UNIT TESTS ===")
    print("=" * 60)

    # 1. Domain normalization
    raw_domain = "Example.COM."
    norm_domain = norm.normalize_domain(raw_domain)
    print(f"Domain: '{raw_domain}' -> '{norm_domain}'")
    assert norm_domain == "example.com"

    # Domain accidentally passed with URL scheme & path
    raw_domain_url = "https://Sub.Example.COM/login?user=1"
    norm_domain_url = norm.normalize_domain(raw_domain_url)
    print(f"Domain from URL: '{raw_domain_url}' -> '{norm_domain_url}'")
    assert norm_domain_url == "sub.example.com"

    # 2. URL normalization
    raw_url = "HTTPS://Example.COM/path#section"
    norm_url = norm.normalize_url(raw_url)
    print(f"URL: '{raw_url}' -> '{norm_url}'")
    assert norm_url == "https://example.com/path"

    # 3. IPv4 normalization
    raw_ip = " 185.220.101.5 "
    norm_ip = norm.normalize_ipv4(raw_ip)
    print(f"IPv4: '{raw_ip}' -> '{norm_ip}'")
    assert norm_ip == "185.220.101.5"

    # 4. CVE variants normalization
    cve_cases = [
        "cve-2021-25742",
        "CVE–2021–25742",  # Unicode en-dash
        "CVE - 2021 - 25742",
    ]
    for cve_raw in cve_cases:
        cve_norm = norm.normalize_cve(cve_raw)
        print(f"CVE variant: '{cve_raw}' -> '{cve_norm}'")
        assert cve_norm == "CVE-2021-25742"

    # 5. MITRE ATT&CK technique normalization
    raw_tech = "t1036.003"
    norm_tech = norm.normalize_attack_technique(raw_tech)
    print(f"Technique: '{raw_tech}' -> '{norm_tech}'")
    assert norm_tech == "T1036.003"

    # 6. Hash normalization
    hash_upper = "FFE99296D0D826A4B27CC8812403965A"
    hash_lower = "ffe99296d0d826a4b27cc8812403965a"
    assert norm.normalize_hash(hash_upper) == norm.normalize_hash(hash_lower)
    assert norm.identify_hash_type(hash_upper) == "md5"
    print(f"Hash: '{hash_upper}' -> '{norm.normalize_hash(hash_upper)}' (Type: md5)")

    # 7. Generic textual entity normalization
    text_1 = " TeamTNT "
    text_2 = "teamtnt"
    assert norm.normalize_entity_text(text_1) == norm.normalize_entity_text(text_2)
    print(f"Textual Entity: '{text_1}' vs '{text_2}' -> '{norm.normalize_entity_text(text_1)}'")

    print("\n" + "=" * 60)
    print("=== PART 2: ENTITY RESOLUTION & DEDUPLICATION TESTS ===")
    print("=" * 60)

    # Prepare list of entity instances with duplicates and multiple sources
    raw_entities = [
        # TeamTNT entities from 2 different sources
        resolver.create_entity(
            entity_type="threat_actor",
            raw_value=" TeamTNT ",
            display_value="TeamTNT Actor",
            source="CTI-REALM",
            metadata={"observed_campaigns": ["K8s Cryptomining"]},
        ),
        resolver.create_entity(
            entity_type="threat_actor",
            raw_value="teamtnt",
            display_value="TeamTNT",
            source="DigitalSide",
            metadata={"confidence": 0.95},
        ),
        # CVE entities with different formatting
        resolver.create_entity(
            entity_type="vulnerability",
            raw_value="cve-2021-25742",
            source="CTI-REALM",
        ),
        resolver.create_entity(
            entity_type="vulnerability",
            raw_value="CVE–2021–25742",  # Unicode dash
            source="NVD",
            metadata={"cvss": 8.8},
        ),
        # Hash entities (upper vs lower)
        resolver.create_entity(
            entity_type="md5",
            raw_value="FFE99296D0D826A4B27CC8812403965A",
            source="DigitalSide",
        ),
        resolver.create_entity(
            entity_type="md5",
            raw_value="ffe99296d0d826a4b27cc8812403965a",
            source="Tetragon",
        ),
        # Technique entities
        resolver.create_entity(
            entity_type="attack_technique",
            raw_value="t1036.003",
            display_value="Rename Legitimate Utilities",
            source="MITRE",
        ),
        resolver.create_entity(
            entity_type="attack_technique",
            raw_value="T1036.003",
            display_value="Masquerading: Rename Legitimate Utilities",
            source="CTI-REALM",
        ),
        # Two entities with the SAME name but DIFFERENT types (MUST NOT MERGE)
        resolver.create_entity(
            entity_type="tool",
            raw_value="curl",
            display_value="cURL Utility",
            source="Linux LOLBins",
        ),
        resolver.create_entity(
            entity_type="threat_actor",
            raw_value="curl",
            display_value="CURL Cyber Crew",
            source="DarkWeb Intel",
        ),
    ]

    print(f"Total raw entities before dedup: {len(raw_entities)}")
    deduplicated = resolver.deduplicate_entities(raw_entities)
    print(f"Total canonical entities after dedup: {len(deduplicated)}")

    # Assertions on deduplication counts:
    # 2 TeamTNT -> 1
    # 2 CVE-2021-25742 -> 1
    # 2 Hash -> 1
    # 2 Technique -> 1
    # 1 tool:curl + 1 threat_actor:curl -> 2 (distinct!)
    # Total expected: 1 + 1 + 1 + 1 + 2 = 6 entities
    assert len(deduplicated) == 6, f"Expected 6 deduplicated entities, got {len(deduplicated)}"

    # Check that tool:curl and threat_actor:curl remained separate
    curl_entities = [e for e in deduplicated if "curl" in e.canonical_id]
    assert len(curl_entities) == 2, f"Expected 2 distinct curl entities, got {len(curl_entities)}"
    types = {e.entity_type for e in curl_entities}
    assert types == {"tool", "threat_actor"}, f"Expected types {{'tool', 'threat_actor'}}, got {types}"

    print("\n--- DEDUPLICATED CANONICAL ENTITIES ---")
    for idx, ent in enumerate(deduplicated, start=1):
        sources = ent.metadata.get("sources", [ent.source])
        print(f"Entity #{idx}:")
        print(f"  - Canonical ID:    {ent.canonical_id}")
        print(f"  - Entity Type:     {ent.entity_type}")
        print(f"  - Canonical Value: '{ent.canonical_value}'")
        print(f"  - Display Value:   '{ent.display_value}'")
        print(f"  - Original Value:  '{ent.metadata.get('original_value')}'")
        print(f"  - Aliases:         {ent.aliases}")
        print(f"  - Sources:         {sources}")
        print()

    # Verify TeamTNT merged sources and aliases
    teamtnt = next(e for e in deduplicated if e.canonical_id == "threat_actor:teamtnt")
    assert "CTI-REALM" in teamtnt.metadata["sources"]
    assert "DigitalSide" in teamtnt.metadata["sources"]
    assert len(teamtnt.aliases) >= 2

    # Verify CVE merged sources and metadata
    cve = next(e for e in deduplicated if e.canonical_id == "vulnerability:CVE-2021-25742")
    assert "CTI-REALM" in cve.metadata["sources"]
    assert "NVD" in cve.metadata["sources"]
    assert cve.metadata.get("cvss") == 8.8

    print("=== ALL NORMALIZATION & RESOLUTION TESTS PASSED SUCCESSFULLY ===")


if __name__ == "__main__":
    test_normalization_and_resolution()

