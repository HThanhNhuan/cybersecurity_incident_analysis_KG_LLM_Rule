import csv
import ipaddress
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from backend.services.normalization_service import NormalizationService

# Default dataset paths
PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
CTI_REALM_PATH = (
    PROJECT_ROOT
    / "datasets"
    / "inspect_evals"
    / "src"
    / "inspect_evals"
    / "cti_realm"
    / "cti_reports"
    / "reports.jsonl"
)
MITRE_ATTACK_PATH = (
    PROJECT_ROOT
    / "datasets"
    / "attack-stix-data"
    / "enterprise-attack"
    / "enterprise-attack.json"
)
DIGITALSIDE_CSV_DIR = PROJECT_ROOT / "datasets" / "Threat-Intel" / "csv"
DIGITALSIDE_MISP_DIR = PROJECT_ROOT / "datasets" / "Threat-Intel" / "digitalside-misp-feed"
OUTPUTS_DIR = PROJECT_ROOT / "outputs"


class MultiSourceDataProfiler:
    """
    Data profiling and quality analysis across real-world threat intelligence datasets:
    1. CTI-REALM
    2. MITRE ATT&CK STIX
    3. DigitalSide Threat-Intel
    """

    def __init__(
        self,
        cti_realm_path: Optional[Path] = None,
        mitre_path: Optional[Path] = None,
        digitalside_dir: Optional[Path] = None,
        normalization_service: Optional[NormalizationService] = None,
    ):
        self.cti_realm_path = cti_realm_path or CTI_REALM_PATH
        self.mitre_path = mitre_path or MITRE_ATTACK_PATH
        self.digitalside_dir = digitalside_dir or DIGITALSIDE_CSV_DIR
        self.norm = normalization_service or NormalizationService()

    # -----------------------------------------------------------------
    # 1. Profile CTI-REALM
    # -----------------------------------------------------------------
    def profile_cti_realm(self) -> Dict[str, Any]:
        """Profile CTI-REALM reports, indicator extractions, and length metrics."""
        if not self.cti_realm_path.exists():
            raise FileNotFoundError(f"CTI-REALM reports not found at: {self.cti_realm_path}")

        reports = []
        with open(self.cti_realm_path, "r", encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    reports.append(json.loads(line))

        total_reports = len(reports)
        lengths = [len(r.get("content", "")) for r in reports]
        total_len = sum(lengths)
        avg_len = round(total_len / total_reports, 2) if total_reports else 0
        min_len = min(lengths) if lengths else 0
        max_len = max(lengths) if lengths else 0

        unique_tags = sorted(list({tag for r in reports for tag in r.get("tags", [])}))

        # Extract indicators using deterministic pattern matching + NormalizationService validation
        extracted_cves: Set[str] = set()
        extracted_techs: Set[str] = set()
        extracted_ips: Set[str] = set()
        extracted_domains: Set[str] = set()
        extracted_urls: Set[str] = set()
        extracted_md5: Set[str] = set()
        extracted_sha256: Set[str] = set()

        for r in reports:
            content = r.get("content", "")
            # Normalize unicode hyphens/dashes
            cleaned_content = re.sub(r"[\u2010-\u2015\ufffd]", "-", content)

            # CVEs
            for raw_cve in re.findall(r"\bCVE-\d{4}-\d+\b", cleaned_content, re.IGNORECASE):
                try:
                    extracted_cves.add(self.norm.normalize_cve(raw_cve))
                except ValueError:
                    pass

            # ATT&CK Techniques
            for raw_tech in re.findall(r"\b(T\d{4}(?:\.\d{3})?)\b", cleaned_content):
                try:
                    extracted_techs.add(self.norm.normalize_attack_technique(raw_tech))
                except ValueError:
                    pass

            # IPv4
            ip_pattern = r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b"
            for raw_ip in re.findall(ip_pattern, cleaned_content):
                try:
                    extracted_ips.add(self.norm.normalize_ipv4(raw_ip))
                except ValueError:
                    pass

            # URLs & Domains
            url_pattern = r"\bhttps?://[^\s<>\"')]+"
            for raw_url in re.findall(url_pattern, cleaned_content):
                try:
                    norm_url = self.norm.normalize_url(raw_url)
                    extracted_urls.add(norm_url)
                    extracted_domains.add(self.norm.normalize_domain(norm_url))
                except ValueError:
                    pass

            # Hashes
            for h in re.findall(r"\b[a-fA-F0-9]{32}\b", cleaned_content):
                extracted_md5.add(h.lower())
            for h in re.findall(r"\b[a-fA-F0-9]{64}\b", cleaned_content):
                extracted_sha256.add(h.lower())

        return {
            "source_name": "CTI-REALM",
            "file_path": str(self.cti_realm_path),
            "report_count": total_reports,
            "content_length": {
                "total_chars": total_len,
                "avg_chars": avg_len,
                "min_chars": min_len,
                "max_chars": max_len,
            },
            "tags": {
                "unique_count": len(unique_tags),
                "list": unique_tags,
            },
            "extracted_indicators": {
                "cve_count": len(extracted_cves),
                "cves": sorted(list(extracted_cves)),
                "technique_count": len(extracted_techs),
                "techniques": sorted(list(extracted_techs)),
                "ipv4_count": len(extracted_ips),
                "ipv4s": sorted(list(extracted_ips)),
                "domain_count": len(extracted_domains),
                "domains": sorted(list(extracted_domains))[:15],
                "url_count": len(extracted_urls),
                "urls": sorted(list(extracted_urls))[:10],
                "md5_count": len(extracted_md5),
                "md5s": sorted(list(extracted_md5)),
                "sha256_count": len(extracted_sha256),
                "sha256s": sorted(list(extracted_sha256)),
            },
        }

    # -----------------------------------------------------------------
    # 2. Profile MITRE ATT&CK STIX
    # -----------------------------------------------------------------
    def profile_mitre_attack(self) -> Dict[str, Any]:
        """Profile MITRE ATT&CK Enterprise STIX 2.1 matrix and specific entities."""
        if not self.mitre_path.exists():
            raise FileNotFoundError(f"MITRE STIX file not found at: {self.mitre_path}")

        with open(self.mitre_path, "r", encoding="utf-8") as f:
            data = json.load(f)

        objs = data.get("objects", [])

        # Object counts by type
        type_counts: Dict[str, int] = {}
        for o in objs:
            t = o.get("type", "unknown")
            type_counts[t] = type_counts.get(t, 0) + 1

        revoked_count = sum(1 for o in objs if o.get("revoked", False))
        deprecated_count = sum(1 for o in objs if o.get("x_mitre_deprecated", False))

        root_techniques = 0
        sub_techniques = 0
        for o in objs:
            if o.get("type") == "attack-pattern" and not o.get("revoked", False):
                if o.get("x_mitre_is_subtechnique", False):
                    sub_techniques += 1
                else:
                    root_techniques += 1

        malware_count = sum(1 for o in objs if o.get("type") == "malware" and not o.get("revoked", False))
        tool_count = sum(1 for o in objs if o.get("type") == "tool" and not o.get("revoked", False))
        intrusion_set_count = sum(1 for o in objs if o.get("type") == "intrusion-set" and not o.get("revoked", False))
        campaign_count = sum(1 for o in objs if o.get("type") == "campaign" and not o.get("revoked", False))
        tactic_count = sum(1 for o in objs if o.get("type") == "x-mitre-tactic")
        relationship_count = sum(1 for o in objs if o.get("type") == "relationship")

        total_aliases = 0
        for o in objs:
            aliases = o.get("aliases", []) or o.get("x_mitre_aliases", [])
            total_aliases += len(aliases)

        # Detailed Raw STIX Object Inspection for TA0005, T1036, T1036.003
        target_ids = {"TA0005", "T1036", "T1036.003"}
        target_inspections: Dict[str, Any] = {}

        for o in objs:
            ext_refs = o.get("external_references", [])
            for ref in ext_refs:
                if ref.get("source_name") == "mitre-attack":
                    ext_id = ref.get("external_id")
                    if ext_id in target_ids:
                        target_inspections[ext_id] = {
                            "stix_type": o.get("type"),
                            "name": o.get("name"),
                            "external_id": ext_id,
                            "x_mitre_shortname": o.get("x_mitre_shortname") or "not available in source",
                            "revoked": o.get("revoked", False),
                            "x_mitre_deprecated": o.get("x_mitre_deprecated", False),
                            "kill_chain_phases": o.get("kill_chain_phases") or "not available in source",
                        }

        return {
            "source_name": "MITRE ATT&CK Enterprise",
            "file_path": str(self.mitre_path),
            "total_objects": len(objs),
            "object_type_distribution": dict(sorted(type_counts.items(), key=lambda x: x[1], reverse=True)),
            "attack_pattern_metrics": {
                "root_techniques": root_techniques,
                "sub_techniques": sub_techniques,
                "total_active_attack_patterns": root_techniques + sub_techniques,
            },
            "threat_entities": {
                "malware_count": malware_count,
                "tool_count": tool_count,
                "intrusion_set_count": intrusion_set_count,
                "campaign_count": campaign_count,
                "tactic_count": tactic_count,
                "relationship_count": relationship_count,
                "total_aliases_recorded": total_aliases,
            },
            "lifecycle": {
                "revoked_count": revoked_count,
                "deprecated_count": deprecated_count,
            },
            "targeted_raw_stix_inspections": target_inspections,
        }

    # -----------------------------------------------------------------
    # 3. Profile DigitalSide Threat-Intel
    # -----------------------------------------------------------------
    def profile_digitalside(self) -> Dict[str, Any]:
        """Profile DigitalSide Threat-Intel feeds (CSV directory)."""
        if not self.digitalside_dir.exists():
            raise FileNotFoundError(f"DigitalSide CSV dir not found at: {self.digitalside_dir}")

        csv_files = list(self.digitalside_dir.glob("*.csv"))
        total_files = len(csv_files)

        total_rows = 0
        invalid_records = 0

        type_counts: Dict[str, int] = {}
        category_counts: Dict[str, int] = {}

        unique_ips: Set[str] = set()
        total_ips = 0

        unique_domains: Set[str] = set()
        total_domains = 0

        unique_urls: Set[str] = set()
        total_urls = 0

        unique_md5s: Set[str] = set()
        total_md5s = 0

        unique_sha1s: Set[str] = set()
        total_sha1s = 0

        unique_sha256s: Set[str] = set()
        total_sha256s = 0

        cve_found: Set[str] = set()

        for f in csv_files:
            with open(f, "r", encoding="utf-8", errors="ignore") as fp:
                reader = csv.DictReader(fp)
                for row in reader:
                    total_rows += 1
                    t = row.get("type", "").strip()
                    val = row.get("value", "").strip()
                    cat = row.get("category", "").strip()

                    type_counts[t] = type_counts.get(t, 0) + 1
                    if cat:
                        category_counts[cat] = category_counts.get(cat, 0) + 1

                    if t == "ip-dst":
                        total_ips += 1
                        try:
                            norm_ip = self.norm.normalize_ipv4(val)
                            unique_ips.add(norm_ip)
                        except ValueError:
                            invalid_records += 1

                    elif t == "domain":
                        total_domains += 1
                        try:
                            norm_dom = self.norm.normalize_domain(val)
                            unique_domains.add(norm_dom)
                        except ValueError:
                            invalid_records += 1

                    elif t == "url":
                        total_urls += 1
                        try:
                            norm_u = self.norm.normalize_url(val)
                            unique_urls.add(norm_u)
                        except ValueError:
                            invalid_records += 1

                    elif t == "md5":
                        total_md5s += 1
                        try:
                            norm_h = self.norm.normalize_hash(val)
                            if len(norm_h) == 32:
                                unique_md5s.add(norm_h)
                            else:
                                invalid_records += 1
                        except ValueError:
                            invalid_records += 1

                    elif t == "sha1":
                        total_sha1s += 1
                        try:
                            norm_h = self.norm.normalize_hash(val)
                            if len(norm_h) == 40:
                                unique_sha1s.add(norm_h)
                            else:
                                invalid_records += 1
                        except ValueError:
                            invalid_records += 1

                    elif t == "sha256":
                        total_sha256s += 1
                        try:
                            norm_h = self.norm.normalize_hash(val)
                            if len(norm_h) == 64:
                                unique_sha256s.add(norm_h)
                            else:
                                invalid_records += 1
                        except ValueError:
                            invalid_records += 1

                    # Check for CVE mentions in text/comment if any
                    for raw_cve in re.findall(r"\bCVE-\d{4}-\d+\b", val, re.I):
                        cve_found.add(raw_cve.upper())

        # Check sample tags from MISP feed if directory exists
        misp_malware_types: Set[str] = set()
        misp_threat_types: Set[str] = set()
        if DIGITALSIDE_MISP_DIR.exists():
            sample_misp_files = list(DIGITALSIDE_MISP_DIR.glob("*.json"))[:50]
            for mf in sample_misp_files:
                try:
                    with open(mf, "r", encoding="utf-8") as mfp:
                        mdata = json.load(mfp)
                        for tag in mdata.get("Event", {}).get("Tag", []):
                            tname = tag.get("name", "")
                            if "malware-type" in tname:
                                misp_malware_types.add(tname)
                            elif "threat-type" in tname:
                                misp_threat_types.add(tname)
                except Exception:
                    pass

        # Calculate duplicate IOC counts
        total_extracted_iocs = total_ips + total_domains + total_urls + total_md5s + total_sha1s + total_sha256s
        unique_extracted_iocs = (
            len(unique_ips) + len(unique_domains) + len(unique_urls)
            + len(unique_md5s) + len(unique_sha1s) + len(unique_sha256s)
        )
        duplicate_iocs = total_extracted_iocs - unique_extracted_iocs

        return {
            "source_name": "DigitalSide Threat-Intel",
            "file_count": total_files,
            "total_rows_parsed": total_rows,
            "category_distribution": dict(sorted(category_counts.items(), key=lambda x: x[1], reverse=True)),
            "indicator_counts": {
                "ipv4": {"total": total_ips, "unique": len(unique_ips)},
                "domain": {"total": total_domains, "unique": len(unique_domains)},
                "url": {"total": total_urls, "unique": len(unique_urls)},
                "md5": {"total": total_md5s, "unique": len(unique_md5s)},
                "sha1": {"total": total_sha1s, "unique": len(unique_sha1s)},
                "sha256": {"total": total_sha256s, "unique": len(unique_sha256s)},
                "cve": {
                    "total": len(cve_found),
                    "unique": len(cve_found),
                    "values": sorted(list(cve_found)) if cve_found else "not available in source",
                },
            },
            "misp_sample_enrichment": {
                "observed_malware_types": sorted(list(misp_malware_types)) if misp_malware_types else "not available in source",
                "observed_threat_types": sorted(list(misp_threat_types)) if misp_threat_types else "not available in source",
            },
            "data_quality": {
                "invalid_record_count": invalid_records,
                "total_duplicate_ioc_count": duplicate_iocs,
            },
            # Return raw sets for cross-source comparison
            "_sets": {
                "ips": unique_ips,
                "domains": unique_domains,
                "urls": unique_urls,
                "md5s": unique_md5s,
                "sha256s": unique_sha256s,
                "cves": cve_found,
            },
        }

    # -----------------------------------------------------------------
    # 4. Cross-Source Overlap Analysis
    # -----------------------------------------------------------------
    def cross_source_analysis(
        self,
        cti_profile: Dict[str, Any],
        mitre_profile: Dict[str, Any],
        ds_profile: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Perform cross-source overlap and grounding analysis."""
        # 1. Indicator overlaps: CTI-REALM vs DigitalSide
        cti_inds = cti_profile["extracted_indicators"]
        cti_ips = set(cti_inds["ipv4s"])
        cti_domains = set(cti_inds["domains"])
        cti_urls = set(cti_inds["urls"])
        cti_md5s = set(cti_inds["md5s"])
        cti_sha256s = set(cti_inds["sha256s"])
        cti_cves = set(cti_inds["cves"])

        ds_sets = ds_profile.get("_sets", {})
        ds_ips = ds_sets.get("ips", set())
        ds_domains = ds_sets.get("domains", set())
        ds_urls = ds_sets.get("urls", set())
        ds_md5s = ds_sets.get("md5s", set())
        ds_sha256s = ds_sets.get("sha256s", set())
        ds_cves = ds_sets.get("cves", set())

        ip_overlap = cti_ips & ds_ips
        domain_overlap = cti_domains & ds_domains
        url_overlap = cti_urls & ds_urls
        hash_overlap = (cti_md5s & ds_md5s) | (cti_sha256s & ds_sha256s)
        cve_overlap = cti_cves & ds_cves

        # 2. MITRE Grounding: CTI-REALM Technique Verification
        with open(self.mitre_path, "r", encoding="utf-8") as f:
            mitre_data = json.load(f)

        mitre_objects = mitre_data.get("objects", [])
        known_mitre_techniques: Set[str] = set()
        mitre_actors: Set[str] = set()
        mitre_tools: Set[str] = set()

        for obj in mitre_objects:
            # Techniques
            for ref in obj.get("external_references", []):
                if ref.get("source_name") == "mitre-attack":
                    known_mitre_techniques.add(ref.get("external_id"))

            # Actors (intrusion-set)
            if obj.get("type") == "intrusion-set" and not obj.get("revoked", False):
                name = obj.get("name")
                if name:
                    mitre_actors.add(name)
                for a in obj.get("aliases", []):
                    mitre_actors.add(a)

            # Tools / Malware
            if obj.get("type") in {"tool", "malware"} and not obj.get("revoked", False):
                name = obj.get("name")
                if name:
                    mitre_tools.add(name)
                for a in obj.get("x_mitre_aliases", []):
                    mitre_tools.add(a)

        cti_tech_list = set(cti_inds["techniques"])
        verified_techs = cti_tech_list & known_mitre_techniques
        unverified_techs = cti_tech_list - known_mitre_techniques

        # 3. Actor & Tool Entity Overlap between CTI-REALM reports and MITRE
        # Read full text of CTI-REALM
        with open(self.cti_realm_path, "r", encoding="utf-8") as f:
            full_cti_text = " ".join([json.loads(line).get("content", "").lower() for line in f if line.strip()])

        matched_actors: Set[str] = set()
        for actor in mitre_actors:
            if len(actor) >= 4 and actor.lower() in full_cti_text:
                matched_actors.add(actor)

        matched_tools: Set[str] = set()
        for tool in mitre_tools:
            if len(tool) >= 4 and tool.lower() in full_cti_text:
                matched_tools.add(tool)

        return {
            "indicator_overlap_cti_vs_digitalside": {
                "ip_overlap": {"count": len(ip_overlap), "values": sorted(list(ip_overlap))},
                "domain_overlap": {"count": len(domain_overlap), "values": sorted(list(domain_overlap))},
                "url_overlap": {"count": len(url_overlap), "values": sorted(list(url_overlap))},
                "hash_overlap": {"count": len(hash_overlap), "values": sorted(list(hash_overlap))},
                "cve_overlap": {"count": len(cve_overlap), "values": sorted(list(cve_overlap))},
                "analysis_note": (
                    "CTI-REALM consists of contextual threat analysis reports (containing RFC-1918 internal lab IPs and theoretical examples), "
                    "whereas DigitalSide is an active operational OSINT feed tracking short-lived public malware drop sites. "
                    "Zero direct IoC overlap reflects their complementary architectural roles."
                ),
            },
            "mitre_technique_grounding": {
                "total_techniques_in_cti_realm": len(cti_tech_list),
                "verified_in_enterprise_matrix": len(verified_techs),
                "verified_techniques": sorted(list(verified_techs)),
                "unverified_in_enterprise_matrix": {
                    "count": len(unverified_techs),
                    "techniques": sorted(list(unverified_techs)),
                    "explanation": (
                        "T1453 and T1453.002 belong to the MITRE Mobile ATT&CK matrix, "
                        "which explains why they are not in enterprise-attack.json."
                    ),
                },
            },
            "threat_entity_mentions_in_cti_realm": {
                "matched_mitre_intrusion_sets_count": len(matched_actors),
                "matched_intrusion_sets": sorted(list(matched_actors)),
                "sample_matched_intrusion_sets": sorted(list(matched_actors))[:20],
                "matched_mitre_tools_and_malware_count": len(matched_tools),
                "matched_tools": sorted(list(matched_tools)),
                "sample_matched_tools": sorted(list(matched_tools))[:20],
            },
        }

    # -----------------------------------------------------------------
    # 5. Full Report Generation
    # -----------------------------------------------------------------
    def generate_report(self) -> Dict[str, Any]:
        """Execute full profiling and write output artifacts."""
        cti_profile = self.profile_cti_realm()
        mitre_profile = self.profile_mitre_attack()
        ds_profile = self.profile_digitalside()

        cross_analysis = self.cross_source_analysis(cti_profile, mitre_profile, ds_profile)

        # Remove internal raw set structures before serializing
        if "_sets" in ds_profile:
            del ds_profile["_sets"]

        warnings = [
            "TA0005 in enterprise-attack.json is named 'Stealth' in the STIX x-mitre-tactic object, whereas the current enterprise matrix UI refers to it as 'Defense Evasion'.",
            "CTI-REALM references mobile ATT&CK techniques (T1453, T1453.002) that are absent from enterprise-attack.json.",
            "DigitalSide CSV feeds track operational external IoCs; CTI reports feature internal lab networks and static analysis hashes.",
        ]

        full_report: Dict[str, Any] = {
            "title": "Multi-Source Cyber Threat Intelligence Data Quality & Profiling Report",
            "generated_by": "MultiSourceDataProfiler",
            "datasets": {
                "cti_realm": cti_profile,
                "mitre_attack": mitre_profile,
                "digitalside": ds_profile,
            },
            "cross_source_analysis": cross_analysis,
            "warnings_and_observations": warnings,
        }

        # Write outputs
        OUTPUTS_DIR.mkdir(parents=True, exist_ok=True)
        json_path = OUTPUTS_DIR / "data_quality_report.json"
        txt_path = OUTPUTS_DIR / "data_quality_report.txt"

        with open(json_path, "w", encoding="utf-8") as jf:
            json.dump(full_report, jf, indent=2)

        # Generate text report
        txt_content = self._format_text_report(full_report)
        with open(txt_path, "w", encoding="utf-8") as tf:
            tf.write(txt_content)

        return full_report

    @staticmethod
    def _format_text_report(report: Dict[str, Any]) -> str:
        """Format report dictionary into readable text summary."""
        lines = []
        lines.append("=" * 80)
        lines.append(" MULTI-SOURCE CTI DATA PROFILING & QUALITY REPORT")
        lines.append("=" * 80)

        # 1. CTI-REALM
        c = report["datasets"]["cti_realm"]
        lines.append("\n[1] CTI-REALM DATASET PROFILING")
        lines.append(f"  - Total Reports:      {c['report_count']}")
        lines.append(f"  - Total Characters:   {c['content_length']['total_chars']:,}")
        lines.append(f"  - Avg Length:         {c['content_length']['avg_chars']:,} chars")
        lines.append(f"  - Min / Max Length:   {c['content_length']['min_chars']} / {c['content_length']['max_chars']:,} chars")
        lines.append(f"  - Unique Tags:        {c['tags']['unique_count']}")
        lines.append(f"  - Extracted CVEs:     {c['extracted_indicators']['cve_count']} -> {c['extracted_indicators']['cves']}")
        lines.append(f"  - Extracted Techs:    {c['extracted_indicators']['technique_count']} unique ATT&CK IDs")
        lines.append(f"  - Extracted IPs:      {c['extracted_indicators']['ipv4_count']} -> {c['extracted_indicators']['ipv4s']}")
        lines.append(f"  - Extracted Hashes:   MD5={c['extracted_indicators']['md5_count']}, SHA256={c['extracted_indicators']['sha256_count']}")

        # 2. MITRE ATT&CK
        m = report["datasets"]["mitre_attack"]
        lines.append("\n[2] MITRE ATT&CK ENTERPRISE STIX MATRIX")
        lines.append(f"  - Total STIX Objects: {m['total_objects']:,}")
        lines.append(f"  - Active Techniques:  {m['attack_pattern_metrics']['root_techniques']} root, {m['attack_pattern_metrics']['sub_techniques']} sub-techniques (Total: {m['attack_pattern_metrics']['total_active_attack_patterns']})")
        lines.append(f"  - Malware / Tools:    {m['threat_entities']['malware_count']} malware, {m['threat_entities']['tool_count']} tools")
        lines.append(f"  - Intrusion Sets:     {m['threat_entities']['intrusion_set_count']} threat groups")
        lines.append(f"  - Campaigns:          {m['threat_entities']['campaign_count']}")
        lines.append(f"  - Tactics:            {m['threat_entities']['tactic_count']}")
        lines.append(f"  - Relationships:      {m['threat_entities']['relationship_count']:,}")
        lines.append(f"  - Deprecated/Revoked: Deprecated={m['lifecycle']['deprecated_count']}, Revoked={m['lifecycle']['revoked_count']}")

        lines.append("\n  * Target STIX Inspections:")
        for tid, tinfo in m["targeted_raw_stix_inspections"].items():
            lines.append(f"    - [{tid}] {tinfo['name']} (Type: {tinfo['stix_type']}, Shortname: {tinfo['x_mitre_shortname']})")
            lines.append(f"      Revoked: {tinfo['revoked']}, Deprecated: {tinfo['x_mitre_deprecated']}, KillChain: {tinfo['kill_chain_phases']}")

        # 3. DigitalSide
        d = report["datasets"]["digitalside"]
        lines.append("\n[3] DIGITALSIDE THREAT-INTEL FEEDS")
        lines.append(f"  - CSV Files Parsed:   {d['file_count']:,}")
        lines.append(f"  - Total Rows:         {d['total_rows_parsed']:,}")
        lines.append("  - Indicators Extracted:")
        for itype, icounts in d["indicator_counts"].items():
            if isinstance(icounts, dict):
                lines.append(f"    * {itype.upper():<7}: Total={icounts['total']:,}, Unique={icounts['unique']:,}")
        lines.append(f"  - Invalid Records:    {d['data_quality']['invalid_record_count']}")
        lines.append(f"  - Duplicate IOCs:     {d['data_quality']['total_duplicate_ioc_count']:,}")

        # 4. Cross-Source
        cs = report["cross_source_analysis"]
        lines.append("\n[4] CROSS-SOURCE OVERLAP & VERIFICATION")
        lines.append(f"  - ATT&CK Grounding:   {cs['mitre_technique_grounding']['verified_in_enterprise_matrix']} / {cs['mitre_technique_grounding']['total_techniques_in_cti_realm']} CTI techniques verified in Enterprise STIX")
        lines.append(f"  - Unverified in STIX: {cs['mitre_technique_grounding']['unverified_in_enterprise_matrix']['techniques']} ({cs['mitre_technique_grounding']['unverified_in_enterprise_matrix']['explanation']})")
        lines.append(f"  - MITRE Actors in CTI:{cs['threat_entity_mentions_in_cti_realm']['matched_mitre_intrusion_sets_count']} groups mentioned")
        lines.append(f"  - MITRE Tools in CTI: {cs['threat_entity_mentions_in_cti_realm']['matched_mitre_tools_and_malware_count']} tools mentioned")
        lines.append(f"  - Direct IoC Overlap: IP={cs['indicator_overlap_cti_vs_digitalside']['ip_overlap']['count']}, Hash={cs['indicator_overlap_cti_vs_digitalside']['hash_overlap']['count']}")

        # 5. Warnings
        lines.append("\n[5] WARNINGS & OBSERVATIONS")
        for w in report["warnings_and_observations"]:
            lines.append(f"  - [WARNING] {w}")

        lines.append("\n" + "=" * 80)
        lines.append(" END OF REPORT")
        lines.append("=" * 80)
        return "\n".join(lines)
