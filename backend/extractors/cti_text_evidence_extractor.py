"""Deterministic CTI Text Evidence Extractor.

Extracts UnifiedEvidenceRecord instances from narrative CTI reports (CTI-REALM reports.jsonl)
with strict guards against false positives, Unicode span accuracy, authentic ATT&CK validation,
and explicit accounting of discarded/skipped candidates via SkippedExtraction.

Key Guarantees:
- EvidenceRole: strictly SOURCE_CLAIM (narrative statements are claims, not ground truth).
- Unicode Span Offsets: 0-indexed character offsets strictly verifiable as content[start:end] == raw_value.
- Authenticated ATT&CK Techniques: regex matches (e.g. T1059.001) are candidates only; validated
  against authentic MITRE ATT&CK catalog. Unregistered IDs (e.g. T9999) are logged in SkippedExtraction.
- Authentic Entity Aliases: extracted via regex word boundaries (\b), minimum length requirements,
  and extensive ambiguity catalogs (rejecting common English verbs/nouns, country names, system commands).
- Domain Extraction: rejects filenames (file.txt, script.py, node.js), common abbreviations (e.g.),
  and non-existent TLDs.
- Normalization Failure Preservation: malformed indicators are never silently discarded; retained with
  quality_flags=['normalization_failed'] and normalized_value=None.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
from typing import Any, Dict, List, Optional, Set, Tuple

from backend.adapters.base_adapter import RawSourceRecord
from backend.adapters.mitre_attack_adapter import MitreAttackAdapter
from backend.extractors.base_extractor import (
    BaseEvidenceExtractor,
    ExtractionResult,
    SkippedExtraction,
)
from backend.models.evidence import (
    EvidenceConfidence,
    EvidenceEntityRef,
    EvidenceRole,
    EvidenceSource,
    EvidenceType,
    UnifiedEvidenceRecord,
    generate_deterministic_evidence_id,
)
from backend.services.normalization_service import NormalizationService


class CTITextEvidenceExtractor(BaseEvidenceExtractor):
    """Deterministic extractor for narrative threat intelligence text records."""

    # Words that overlap with English vocabulary, country names, or common commands
    AMBIGUOUS_ALIASES: Set[str] = {
        # Common English verbs and nouns
        "who", "find", "cat", "more", "patch", "date", "tar", "curl", "echo", "net",
        "dir", "at", "ping", "system", "setup", "cmd", "help", "reg", "task", "sc",
        "time", "tree", "ftp", "type", "move", "copy", "bits", "route", "host",
        "start", "stop", "kill", "ps", "ip", "id", "run", "log", "agent", "service",
        "monitor", "clean", "driver", "drop", "inject", "key", "loader", "shell",
        "spy", "trojan", "worm", "base", "cert", "control", "debug", "disk", "expand",
        "format", "label", "mode", "recover", "replace", "sort", "wait", "audit",
        "command", "event", "power", "query", "record", "test", "build", "call",
        "change", "create", "delete", "download", "execute", "file", "group", "hook",
        "install", "list", "load", "make", "open", "read", "save", "send", "set",
        "show", "update", "upload", "use", "view", "write", "page", "client",
        "server", "packet", "traffic", "network", "connection", "process", "thread",
        "memory", "directory", "folder", "registry", "socket", "port", "session",
        "token", "cookie", "script", "string", "code", "data", "text", "table",
        "column", "row", "user", "admin", "root", "guest", "account", "password",
        "signature", "certificate", "manager", "engine", "module", "plugin", "library",
        "package", "installer", "version", "release", "status", "alert", "incident",
        "ticket", "job", "queue", "worker", "handler", "listener", "proxy", "gateway",
        "router", "switch", "firewall", "shield", "guard", "scanner", "detector",
        "sensor", "probe", "collector", "analyzer", "reporter", "dashboard", "portal",
        "console", "terminal", "prompt", "window", "screen", "device", "drive",
        "volume", "partition", "cluster", "node", "cloud", "container", "pod",
        "image", "layer", "repository", "commit", "branch", "tag", "blob", "source",
        "target", "action", "level", "result", "status", "code", "link", "title",
        "content", "report", "rule", "item", "input", "output", "play", "silence",
        "ps1", "empire", "cuba",
        # Country / territory names frequently mentioned as geographic context
        "china", "russia", "iran", "korea", "georgia", "india", "pakistan", "ukraine",
        "brazil", "canada", "mexico", "japan", "france", "germany", "italy", "spain",
        "israel", "egypt", "turkey", "greece", "poland", "sweden", "norway", "denmark",
        "finland", "chile", "peru", "colombia", "argentina", "iraq", "syria", "lebanon",
        "jordan", "yemen", "oman", "qatar", "kuwait", "bahrain", "uae", "taiwan",
        "vietnam", "thailand", "singapore", "malaysia", "indonesia", "philippines",
        "austria", "belgium", "ireland", "portugal", "romania", "czech", "hungary",
        "bulgaria", "serbia", "croatia", "slovakia", "slovenia", "estonia", "latvia",
        "lithuania", "cyprus", "malta", "luxembourg", "iceland", "albania", "moldova",
        "belarus", "armenia", "azerbaijan", "kazakhstan", "uzbekistan", "turkmenistan",
        "kyrgyzstan", "tajikistan", "afghanistan", "bangladesh", "myanmar", "cambodia",
        "laos", "mongolia", "nepal", "australia", "new zealand", "south africa", "nigeria",
        "kenya", "morocco", "algeria", "tunisia", "libya", "sudan", "ethiopia", "ghana",
    }

    # File extensions that must not be confused with domain TLDs
    REJECT_EXTENSIONS: Set[str] = {
        "txt", "exe", "dll", "bin", "py", "sh", "json", "csv", "pdf", "zip", "doc",
        "docx", "xls", "xlsx", "ppt", "pptx", "tar", "gz", "7z", "png", "jpg", "jpeg",
        "gif", "yaml", "yml", "xml", "log", "md", "dat", "conf", "ini", "service",
        "bat", "ps1", "html", "htm", "css", "js", "ts", "go", "rs", "cpp", "c", "h",
        "java", "class", "jar", "rpm", "deb", "so", "dylib", "apk", "iso", "img",
        "svg", "sql", "cfg", "lock", "env", "bak", "tmp", "old", "swp", "vbs", "sys",
        "ko", "wasm", "map", "pyc", "whl", "tar", "xz", "bz2", "zst",
    }

    # Common code tokens / abbreviations that resemble domains
    REJECT_TOKENS: Set[str] = {
        "node.js", "vue.js", "react.js", "script.js", "angular.js", "chart.js", "next.js",
        "e.g.", "i.e.", "etc.", "vs.", "al.", "et.al", "fig.", "ref.", "no.", "vol.",
    }

    # Standard set of valid top-level domains (generic, sponsored, common ccTLDs)
    VALID_TLDS: Set[str] = {
        "com", "org", "net", "edu", "gov", "mil", "int", "info", "biz", "name",
        "pro", "aero", "coop", "museum", "mobi", "asia", "tel", "travel",
        "io", "ai", "co", "me", "tv", "cc", "xyz", "top", "site", "online", "tech",
        "app", "dev", "cloud", "security", "live", "club", "store", "vip", "shop",
        "space", "blog", "link", "icu", "wiki", "digital", "agency", "systems",
        "network", "zone", "today", "group", "company", "solutions", "expert",
        "center", "services", "tools", "team", "life", "world", "global",
        "ac", "ad", "ae", "af", "ag", "al", "am", "ao", "aq", "ar", "as", "at",
        "au", "aw", "ax", "az", "ba", "bb", "bd", "be", "bf", "bg", "bh", "bi",
        "bj", "bm", "bn", "bo", "br", "bs", "bt", "bw", "by", "bz", "ca", "cd",
        "cf", "cg", "ch", "ci", "ck", "cl", "cm", "cn", "co", "cr", "cu", "cv",
        "cw", "cx", "cy", "cz", "de", "dj", "dk", "dm", "do", "dz", "ec", "ee",
        "eg", "er", "es", "et", "eu", "fi", "fj", "fk", "fm", "fo", "fr", "ga",
        "gd", "ge", "gf", "gg", "gh", "gi", "gl", "gm", "gn", "gp", "gq", "gr",
        "gs", "gt", "gu", "gw", "gy", "hk", "hm", "hn", "hr", "ht", "hu", "id",
        "ie", "il", "im", "in", "io", "iq", "ir", "is", "it", "je", "jm", "jo",
        "jp", "ke", "kg", "kh", "ki", "km", "kn", "kp", "kr", "kw", "ky", "kz",
        "la", "lb", "lc", "li", "lk", "lr", "ls", "lt", "lu", "lv", "ly", "ma",
        "mc", "md", "me", "mg", "mh", "mk", "ml", "mm", "mn", "mo", "mp", "mq",
        "mr", "ms", "mt", "mu", "mv", "mw", "mx", "my", "mz", "na", "nc", "ne",
        "nf", "ng", "ni", "nl", "no", "np", "nr", "nu", "nz", "om", "pa", "pe",
        "pf", "pg", "ph", "pk", "pl", "pm", "pn", "pr", "ps", "pt", "pw", "py",
        "qa", "re", "ro", "rs", "ru", "rw", "sa", "sb", "sc", "sd", "se", "sg",
        "sh", "si", "sk", "sl", "sm", "sn", "so", "sr", "ss", "st", "su", "sv",
        "sx", "sy", "sz", "tc", "td", "tf", "tg", "th", "tj", "tk", "tl", "tm",
        "tn", "to", "tr", "tt", "tv", "tw", "tz", "ua", "ug", "uk", "us", "uy",
        "uz", "va", "vc", "ve", "vg", "vi", "vn", "vu", "wf", "ws", "ye", "yt",
        "za", "zm", "zw"
    }

    # ccTLDs that frequently collide with standard property keys (e.g. account.id, container.name)
    OVERLOADED_CCTLDS: Set[str] = {"id", "in", "is", "it", "to", "so", "do", "am", "as", "name", "me"}

    # Common object property names that precede overloaded ccTLDs
    OBJECT_PROPERTY_PREFIXES: Set[str] = {
        "account", "rule", "container", "pod", "user", "host", "file", "event",
        "data", "process", "device", "policy", "role", "group", "item", "member",
        "node", "cluster", "session", "cloud", "compliance", "vulnerability"
    }

    # Kubernetes API groups and schema namespaces (not external network domain IOCs)
    K8S_API_GROUPS: Set[str] = {
        "authorization.k8s.io",
        "rbac.authorization.k8s.io",
        "admissionregistration.k8s.io",
        "authentication.k8s.io",
        "certificates.k8s.io",
        "coordination.k8s.io",
        "networking.k8s.io",
        "policy.k8s.io",
        "scheduling.k8s.io",
        "storage.k8s.io",
        "node.k8s.io",
        "apps.k8s.io",
        "batch.k8s.io",
        "events.k8s.io",
        "autoscaling.k8s.io",
        "flowcontrol.apiserver.k8s.io",
        "discovery.k8s.io",
        "internal.apiserver.k8s.io",
        "resource.k8s.io",
        "snapshot.storage.k8s.io",
        "metrics.k8s.io",
        "custom.metrics.k8s.io",
        "external.metrics.k8s.io",
        "apiextensions.k8s.io",
    }

    # Context markers indicating Kubernetes manifest / schema / RBAC syntax
    K8S_CONTEXT_MARKERS: Set[str] = {
        "kubernetes", "k8s", "rbac", "clusterrole", "rolebinding", "clusterrolebinding",
        "serviceaccount", "kubectl", "apigroups", "apiversion", "namespace", "webhook",
        "admissionregistration", "selfsubjectrulesreviews", "selfsubjectaccessreviews",
        "subjectaccessreview", "tokenreview", "customresourcedefinition", "crd",
        "kube-system", "kube-apiserver", "api server", "manifest", "apis/", "api/",
        "validatingwebhook", "mutatingwebhook", "resources:", "verbs:", "rules:"
    }

    # Pre-compiled regexes
    CVE_PATTERN = re.compile(r"\b(?:CVE|cve)[\u2010-\u2015\ufffd\-]\d{4}[\u2010-\u2015\ufffd\-]\d{4,7}\b")
    TECHNIQUE_PATTERN = re.compile(r"\b(T\d{4}(?:\.\d{3})?)\b")
    TACTIC_PATTERN = re.compile(r"\b(TA\d{4})\b")
    IPV4_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
    MD5_PATTERN = re.compile(r"\b[a-fA-F0-9]{32}\b")
    SHA1_PATTERN = re.compile(r"\b[a-fA-F0-9]{40}\b")
    SHA256_PATTERN = re.compile(r"\b[a-fA-F0-9]{64}\b")
    URL_PATTERN = re.compile(r"https?://[^\s<>\"'{}|\\^`\[\]]+", re.IGNORECASE)
    DOMAIN_PATTERN = re.compile(
        r"\b(?!(?:https?://|ftp://|//))([a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*\.[a-zA-Z]{2,24})\b"
    )

    def __init__(
        self,
        mitre_adapter: Optional[MitreAttackAdapter] = None,
        mitre_catalog: Optional[Dict[str, Any]] = None,
    ):
        self.norm = NormalizationService()
        self.valid_techniques: Dict[str, str] = {}
        self.valid_tactics: Dict[str, str] = {}
        self.mobile_techniques: Dict[str, str] = {}
        self.mobile_tactics: Dict[str, str] = {}
        self.ics_techniques: Dict[str, str] = {}
        self.ics_tactics: Dict[str, str] = {}
        self.alias_catalog: Dict[str, Tuple[str, str, str]] = {}
        self.sorted_aliases: List[str] = []

        if mitre_catalog:
            self._load_from_catalog(mitre_catalog)
        else:
            self._load_from_mitre(mitre_adapter or MitreAttackAdapter())

    def _load_from_catalog(self, catalog: Dict[str, Any]) -> None:
        self.valid_techniques = catalog.get("techniques", {})
        self.valid_tactics = catalog.get("tactics", {})
        self.alias_catalog = catalog.get("aliases", {})
        self.sorted_aliases = sorted(self.alias_catalog.keys(), key=lambda x: len(x), reverse=True)

    def _load_from_mitre(self, adapter: MitreAttackAdapter) -> None:
        """Dynamically build authoritative MITRE catalog from authentic STIX data."""
        groups: Dict[str, Dict[str, Any]] = {}
        malware: Dict[str, Dict[str, Any]] = {}
        tools: Dict[str, Dict[str, Any]] = {}

        for record in adapter.iter_records():
            obj_type = record.source_object_type
            ext_id = record.metadata.get("external_id")
            name = record.metadata.get("name")

            if obj_type == "attack-pattern" and ext_id:
                self.valid_techniques[ext_id] = name or ext_id
            elif obj_type == "x-mitre-tactic" and ext_id:
                self.valid_tactics[ext_id] = name or ext_id
            elif obj_type == "intrusion-set":
                aliases = record.raw_record.get("aliases", [])
                groups[ext_id or record.source_record_id] = {"name": name, "aliases": aliases}
            elif obj_type == "malware":
                aliases = record.raw_record.get("x_mitre_aliases", [])
                malware[ext_id or record.source_record_id] = {"name": name, "aliases": aliases}
            elif obj_type == "tool":
                aliases = record.raw_record.get("x_mitre_aliases", [])
                tools[ext_id or record.source_record_id] = {"name": name, "aliases": aliases}

        for gid, gdata in groups.items():
            names = [gdata["name"]] + gdata["aliases"]
            for n in names:
                if n and len(n.strip()) >= 2:
                    self.alias_catalog[n.strip()] = ("threat_actor", gid, gdata["name"])

        for mid, mdata in malware.items():
            names = [mdata["name"]] + mdata["aliases"]
            for n in names:
                if n and len(n.strip()) >= 2:
                    self.alias_catalog[n.strip()] = ("malware", mid, mdata["name"])

        for tid, tdata in tools.items():
            names = [tdata["name"]] + tdata["aliases"]
            for n in names:
                if n and len(n.strip()) >= 2:
                    self.alias_catalog[n.strip()] = ("tool", tid, tdata["name"])

        self.sorted_aliases = sorted(self.alias_catalog.keys(), key=lambda x: len(x), reverse=True)

        # Load Mobile and ICS ATT&CK matrices for cross-matrix reference
        workspace_root = adapter.workspace_root
        mobile_path = os.path.join(workspace_root, "datasets/attack-stix-data/mobile-attack/mobile-attack.json")
        ics_path = os.path.join(workspace_root, "datasets/attack-stix-data/ics-attack/ics-attack.json")

        if os.path.isfile(mobile_path):
            try:
                import json
                with open(mobile_path, "r", encoding="utf-8") as f:
                    mob_data = json.load(f)
                for obj in mob_data.get("objects", []):
                    o_type = obj.get("type")
                    name = obj.get("name")
                    for ref in obj.get("external_references", []):
                        ext_id = ref.get("external_id")
                        if ext_id:
                            if o_type == "attack-pattern":
                                self.mobile_techniques[ext_id] = name or ext_id
                            elif o_type == "x-mitre-tactic":
                                self.mobile_tactics[ext_id] = name or ext_id
            except Exception:
                pass

        if os.path.isfile(ics_path):
            try:
                import json
                with open(ics_path, "r", encoding="utf-8") as f:
                    ics_data = json.load(f)
                for obj in ics_data.get("objects", []):
                    o_type = obj.get("type")
                    name = obj.get("name")
                    for ref in obj.get("external_references", []):
                        ext_id = ref.get("external_id")
                        if ext_id:
                            if o_type == "attack-pattern":
                                self.ics_techniques[ext_id] = name or ext_id
                            elif o_type == "x-mitre-tactic":
                                self.ics_tactics[ext_id] = name or ext_id
            except Exception:
                pass

    def extract(self, record: RawSourceRecord) -> ExtractionResult:
        """Extract all deterministic threat evidence from a narrative CTI record."""
        result = ExtractionResult(total_records_processed=1)
        content = record.raw_record.get("content") or record.raw_text or ""
        if not content:
            return result

        # Extracted URL spans so domain extraction can skip redundant URL hostnames
        url_spans: List[Tuple[int, int]] = []

        # 1. URLs
        self._extract_urls(content, record, result, url_spans)

        # 2. Domains (skipping file extensions, code tokens, and URL overlap)
        self._extract_domains(content, record, result, url_spans)

        # 3. IPv4 Addresses (with IP validation)
        self._extract_ipv4(content, record, result)

        # 4. Hashes (MD5, SHA1, SHA256)
        self._extract_hashes(content, record, result)

        # 5. CVEs (with unicode dash normalization)
        self._extract_cves(content, record, result)

        # 6. ATT&CK Techniques (validated against authentic MITRE catalog)
        self._extract_techniques(content, record, result)

        # 7. ATT&CK Tactics (validated against authentic MITRE catalog)
        self._extract_tactics(content, record, result)

        # 8. Threat Actors, Malware, and Tools (MITRE Aliases with false-positive guards)
        self._extract_entities(content, record, result)

        result.stats["evidence_records_count"] = len(result.evidence_records)
        result.stats["skipped_items_count"] = len(result.skipped_items)
        return result

    # =========================================================================
    # INDIVIDUAL EXTRACTOR METHODS
    # =========================================================================

    def _extract_urls(
        self,
        content: str,
        record: RawSourceRecord,
        result: ExtractionResult,
        url_spans: List[Tuple[int, int]],
    ) -> None:
        for match in self.URL_PATTERN.finditer(content):
            raw_val = match.group(0).rstrip(".,;:)\"'>]")
            start = match.start()
            end = start + len(raw_val)
            url_spans.append((start, end))

            quality_flags = []
            try:
                norm_val = self.norm.normalize_url(raw_val)
            except Exception:
                norm_val = None
                quality_flags.append("normalization_failed")

            entity_refs = []
            if norm_val:
                entity_refs.append(
                    EvidenceEntityRef(
                        entity_type="url",
                        canonical_id=norm_val,
                        canonical_value=norm_val,
                        display_value=norm_val,
                    )
                )

            ev_id = generate_deterministic_evidence_id(
                source=EvidenceSource.CTI_REALM,
                source_collection=record.source_collection,
                source_record_id=record.source_record_id,
                source_field="content",
                span=(start, end),
                raw_value=raw_val,
            )
            prov = self.build_provenance_from_raw(
                record=record,
                source_field="content",
                original_value=raw_val,
                span_start=start,
                span_end=end,
            )
            ev = UnifiedEvidenceRecord(
                evidence_id=ev_id,
                evidence_role=EvidenceRole.SOURCE_CLAIM,
                evidence_type=EvidenceType.INDICATOR,
                source=EvidenceSource.CTI_REALM,
                raw_value=raw_val,
                normalized_value=norm_val,
                context=self._get_context(content, start, end),
                entity_refs=entity_refs,
                provenance=prov,
                confidence=EvidenceConfidence(),
                quality_flags=quality_flags,
                metadata={"indicator_type": "url"},
            )
            result.evidence_records.append(ev)

    def _extract_domains(
        self,
        content: str,
        record: RawSourceRecord,
        result: ExtractionResult,
        url_spans: List[Tuple[int, int]],
    ) -> None:
        for match in self.DOMAIN_PATTERN.finditer(content):
            start = match.start()
            end = match.end()
            raw_val = match.group(0)

            # 1. Skip if part of an already extracted URL span
            if any(u_start <= start and end <= u_end for u_start, u_end in url_spans):
                continue

            cand = raw_val.lower().rstrip(".")
            parts = cand.split(".")
            tld = parts[-1]

            # 2. Reject known code tokens / abbreviations
            if cand in self.REJECT_TOKENS:
                result.skipped_items.append(
                    SkippedExtraction(
                        source_record_id=record.source_record_id,
                        source_collection=record.source_collection,
                        source_object_type=record.source_object_type,
                        item_value=raw_val,
                        reason="token_abbreviation_filtered",
                        raw_context=self._get_context(content, start, end),
                    )
                )
                continue

            # 3. Reject file extensions
            if tld in self.REJECT_EXTENSIONS:
                result.skipped_items.append(
                    SkippedExtraction(
                        source_record_id=record.source_record_id,
                        source_collection=record.source_collection,
                        source_object_type=record.source_object_type,
                        item_value=raw_val,
                        reason="non_domain_filename",
                        raw_context=self._get_context(content, start, end),
                    )
                )
                continue

            # 4. Reject invalid or unrecognized TLDs
            if tld not in self.VALID_TLDS:
                result.skipped_items.append(
                    SkippedExtraction(
                        source_record_id=record.source_record_id,
                        source_collection=record.source_collection,
                        source_object_type=record.source_object_type,
                        item_value=raw_val,
                        reason="invalid_tld",
                        raw_context=self._get_context(content, start, end),
                    )
                )
                continue

            # 5. Guard against overloaded ccTLDs on object property access (e.g. account.id, container.name)
            if len(parts) == 2 and tld in self.OVERLOADED_CCTLDS and parts[0] in self.OBJECT_PROPERTY_PREFIXES:
                result.skipped_items.append(
                    SkippedExtraction(
                        source_record_id=record.source_record_id,
                        source_collection=record.source_collection,
                        source_object_type=record.source_object_type,
                        item_value=raw_val,
                        reason="ambiguous_property_access",
                        raw_context=self._get_context(content, start, end),
                    )
                )
                continue

            # 6. Guard against Kubernetes API groups and schema namespaces
            is_k8s_api_group = cand in self.K8S_API_GROUPS or any(
                cand.endswith("." + group) for group in self.K8S_API_GROUPS
            )
            is_k8s_suffix = cand.endswith(".k8s.io") or cand.endswith(".kubernetes.io")

            if is_k8s_api_group or is_k8s_suffix:
                ctx_window = content[max(0, start - 150):min(len(content), end + 150)].lower()
                has_k8s_context = any(marker in ctx_window for marker in self.K8S_CONTEXT_MARKERS)
                if is_k8s_api_group or has_k8s_context:
                    result.skipped_items.append(
                        SkippedExtraction(
                            source_record_id=record.source_record_id,
                            source_collection=record.source_collection,
                            source_object_type=record.source_object_type,
                            item_value=raw_val,
                            reason="kubernetes_api_group_namespace",
                            raw_context=self._get_context(content, start, end),
                        )
                    )
                    continue

            # 7. Normalize domain
            quality_flags = []
            try:
                norm_val = self.norm.normalize_domain(cand)
            except Exception:
                norm_val = None
                quality_flags.append("normalization_failed")

            entity_refs = []
            if norm_val:
                entity_refs.append(
                    EvidenceEntityRef(
                        entity_type="domain",
                        canonical_id=norm_val,
                        canonical_value=norm_val,
                        display_value=norm_val,
                    )
                )

            ev_id = generate_deterministic_evidence_id(
                source=EvidenceSource.CTI_REALM,
                source_collection=record.source_collection,
                source_record_id=record.source_record_id,
                source_field="content",
                span=(start, end),
                raw_value=raw_val,
            )
            prov = self.build_provenance_from_raw(
                record=record,
                source_field="content",
                original_value=raw_val,
                span_start=start,
                span_end=end,
            )
            ev = UnifiedEvidenceRecord(
                evidence_id=ev_id,
                evidence_role=EvidenceRole.SOURCE_CLAIM,
                evidence_type=EvidenceType.INDICATOR,
                source=EvidenceSource.CTI_REALM,
                raw_value=raw_val,
                normalized_value=norm_val,
                context=self._get_context(content, start, end),
                entity_refs=entity_refs,
                provenance=prov,
                confidence=EvidenceConfidence(),
                quality_flags=quality_flags,
                metadata={"indicator_type": "domain"},
            )
            result.evidence_records.append(ev)

    def _extract_ipv4(self, content: str, record: RawSourceRecord, result: ExtractionResult) -> None:
        for match in self.IPV4_PATTERN.finditer(content):
            start = match.start()
            end = match.end()
            raw_val = match.group(0)

            # Validate IPv4 strictly
            try:
                ip = ipaddress.IPv4Address(raw_val)
                norm_val = str(ip)
            except ValueError:
                result.skipped_items.append(
                    SkippedExtraction(
                        source_record_id=record.source_record_id,
                        source_collection=record.source_collection,
                        source_object_type=record.source_object_type,
                        item_value=raw_val,
                        reason="invalid_ipv4_format",
                        raw_context=self._get_context(content, start, end),
                    )
                )
                continue

            entity_refs = [
                EvidenceEntityRef(
                    entity_type="ipv4",
                    canonical_id=norm_val,
                    canonical_value=norm_val,
                    display_value=norm_val,
                )
            ]

            ev_id = generate_deterministic_evidence_id(
                source=EvidenceSource.CTI_REALM,
                source_collection=record.source_collection,
                source_record_id=record.source_record_id,
                source_field="content",
                span=(start, end),
                raw_value=raw_val,
            )
            prov = self.build_provenance_from_raw(
                record=record,
                source_field="content",
                original_value=raw_val,
                span_start=start,
                span_end=end,
            )
            ev = UnifiedEvidenceRecord(
                evidence_id=ev_id,
                evidence_role=EvidenceRole.SOURCE_CLAIM,
                evidence_type=EvidenceType.INDICATOR,
                source=EvidenceSource.CTI_REALM,
                raw_value=raw_val,
                normalized_value=norm_val,
                context=self._get_context(content, start, end),
                entity_refs=entity_refs,
                provenance=prov,
                confidence=EvidenceConfidence(),
                quality_flags=[],
                metadata={"indicator_type": "ipv4"},
            )
            result.evidence_records.append(ev)

    def _extract_hashes(self, content: str, record: RawSourceRecord, result: ExtractionResult) -> None:
        # Check SHA256 first, then SHA1, then MD5 to avoid prefix/substring duplicate collisions
        matched_spans: List[Tuple[int, int]] = []

        for pattern, hash_type in [
            (self.SHA256_PATTERN, "sha256"),
            (self.SHA1_PATTERN, "sha1"),
            (self.MD5_PATTERN, "md5"),
        ]:
            for match in pattern.finditer(content):
                start = match.start()
                end = match.end()
                raw_val = match.group(0)

                if any(m_start <= start and end <= m_end for m_start, m_end in matched_spans):
                    continue

                # Validate hexadecimal characters strictly
                quality_flags = []
                try:
                    norm_val = self.norm.normalize_hash(raw_val)
                except Exception:
                    result.skipped_items.append(
                        SkippedExtraction(
                            source_record_id=record.source_record_id,
                            source_collection=record.source_collection,
                            source_object_type=record.source_object_type,
                            item_value=raw_val,
                            reason="invalid_hash_format",
                            raw_context=self._get_context(content, start, end),
                        )
                    )
                    continue

                matched_spans.append((start, end))
                entity_refs = [
                    EvidenceEntityRef(
                        entity_type=hash_type,
                        canonical_id=norm_val,
                        canonical_value=norm_val,
                        display_value=norm_val,
                    )
                ]

                ev_id = generate_deterministic_evidence_id(
                    source=EvidenceSource.CTI_REALM,
                    source_collection=record.source_collection,
                    source_record_id=record.source_record_id,
                    source_field="content",
                    span=(start, end),
                    raw_value=raw_val,
                )
                prov = self.build_provenance_from_raw(
                    record=record,
                    source_field="content",
                    original_value=raw_val,
                    span_start=start,
                    span_end=end,
                )
                ev = UnifiedEvidenceRecord(
                    evidence_id=ev_id,
                    evidence_role=EvidenceRole.SOURCE_CLAIM,
                    evidence_type=EvidenceType.INDICATOR,
                    source=EvidenceSource.CTI_REALM,
                    raw_value=raw_val,
                    normalized_value=norm_val,
                    context=self._get_context(content, start, end),
                    entity_refs=entity_refs,
                    provenance=prov,
                    confidence=EvidenceConfidence(),
                    quality_flags=quality_flags,
                    metadata={"indicator_type": hash_type},
                )
                result.evidence_records.append(ev)

    def _extract_cves(self, content: str, record: RawSourceRecord, result: ExtractionResult) -> None:
        for match in self.CVE_PATTERN.finditer(content):
            start = match.start()
            end = match.end()
            raw_val = match.group(0)

            quality_flags = []
            try:
                norm_val = self.norm.normalize_cve(raw_val)
            except Exception:
                norm_val = None
                quality_flags.append("normalization_failed")

            entity_refs = []
            if norm_val:
                entity_refs.append(
                    EvidenceEntityRef(
                        entity_type="cve",
                        canonical_id=norm_val,
                        canonical_value=norm_val,
                        display_value=norm_val,
                    )
                )

            ev_id = generate_deterministic_evidence_id(
                source=EvidenceSource.CTI_REALM,
                source_collection=record.source_collection,
                source_record_id=record.source_record_id,
                source_field="content",
                span=(start, end),
                raw_value=raw_val,
            )
            prov = self.build_provenance_from_raw(
                record=record,
                source_field="content",
                original_value=raw_val,
                span_start=start,
                span_end=end,
            )
            ev = UnifiedEvidenceRecord(
                evidence_id=ev_id,
                evidence_role=EvidenceRole.SOURCE_CLAIM,
                evidence_type=EvidenceType.INDICATOR,
                source=EvidenceSource.CTI_REALM,
                raw_value=raw_val,
                normalized_value=norm_val,
                context=self._get_context(content, start, end),
                entity_refs=entity_refs,
                provenance=prov,
                confidence=EvidenceConfidence(),
                quality_flags=quality_flags,
                metadata={"indicator_type": "cve"},
            )
            result.evidence_records.append(ev)

    def _extract_techniques(self, content: str, record: RawSourceRecord, result: ExtractionResult) -> None:
        for match in self.TECHNIQUE_PATTERN.finditer(content):
            start = match.start()
            end = match.end()
            raw_val = match.group(0)
            norm_tech = raw_val.upper()

            # Authentic MITRE ATT&CK catalog validation
            if norm_tech not in self.valid_techniques:
                found_other = False
                other_matrix = None
                if norm_tech in self.mobile_techniques:
                    found_other = True
                    other_matrix = "mobile"
                elif norm_tech in self.ics_techniques:
                    found_other = True
                    other_matrix = "ics"

                result.skipped_items.append(
                    SkippedExtraction(
                        source_record_id=record.source_record_id,
                        source_collection=record.source_collection,
                        source_object_type=record.source_object_type,
                        item_value=raw_val,
                        reason="not_found_in_enterprise_matrix",
                        raw_context=self._get_context(content, start, end),
                        found_in_other_matrix=found_other,
                        matrix=other_matrix,
                    )
                )
                continue

            tech_name = self.valid_techniques[norm_tech]
            entity_refs = [
                EvidenceEntityRef(
                    entity_type="attack_technique",
                    canonical_id=norm_tech,
                    canonical_value=tech_name,
                    display_value=f"{norm_tech} - {tech_name}",
                )
            ]

            ev_id = generate_deterministic_evidence_id(
                source=EvidenceSource.CTI_REALM,
                source_collection=record.source_collection,
                source_record_id=record.source_record_id,
                source_field="content",
                span=(start, end),
                raw_value=raw_val,
            )
            prov = self.build_provenance_from_raw(
                record=record,
                source_field="content",
                original_value=raw_val,
                span_start=start,
                span_end=end,
            )
            ev = UnifiedEvidenceRecord(
                evidence_id=ev_id,
                evidence_role=EvidenceRole.SOURCE_CLAIM,
                evidence_type=EvidenceType.ATTACK_MAPPING,
                source=EvidenceSource.CTI_REALM,
                raw_value=raw_val,
                normalized_value=norm_tech,
                context=self._get_context(content, start, end),
                entity_refs=entity_refs,
                provenance=prov,
                confidence=EvidenceConfidence(),
                quality_flags=[],
                metadata={"mapping_type": "technique"},
            )
            result.evidence_records.append(ev)

    def _extract_tactics(self, content: str, record: RawSourceRecord, result: ExtractionResult) -> None:
        for match in self.TACTIC_PATTERN.finditer(content):
            start = match.start()
            end = match.end()
            raw_val = match.group(0)
            norm_tactic = raw_val.upper()

            # Authentic MITRE ATT&CK tactic catalog validation
            if norm_tactic not in self.valid_tactics:
                found_other = False
                other_matrix = None
                if norm_tactic in self.mobile_tactics:
                    found_other = True
                    other_matrix = "mobile"
                elif norm_tactic in self.ics_tactics:
                    found_other = True
                    other_matrix = "ics"

                result.skipped_items.append(
                    SkippedExtraction(
                        source_record_id=record.source_record_id,
                        source_collection=record.source_collection,
                        source_object_type=record.source_object_type,
                        item_value=raw_val,
                        reason="not_found_in_enterprise_matrix",
                        raw_context=self._get_context(content, start, end),
                        found_in_other_matrix=found_other,
                        matrix=other_matrix,
                    )
                )
                continue

            tactic_name = self.valid_tactics[norm_tactic]
            entity_refs = [
                EvidenceEntityRef(
                    entity_type="tactic",
                    canonical_id=norm_tactic,
                    canonical_value=tactic_name,
                    display_value=f"{norm_tactic} - {tactic_name}",
                )
            ]

            ev_id = generate_deterministic_evidence_id(
                source=EvidenceSource.CTI_REALM,
                source_collection=record.source_collection,
                source_record_id=record.source_record_id,
                source_field="content",
                span=(start, end),
                raw_value=raw_val,
            )
            prov = self.build_provenance_from_raw(
                record=record,
                source_field="content",
                original_value=raw_val,
                span_start=start,
                span_end=end,
            )
            ev = UnifiedEvidenceRecord(
                evidence_id=ev_id,
                evidence_role=EvidenceRole.SOURCE_CLAIM,
                evidence_type=EvidenceType.ATTACK_MAPPING,
                source=EvidenceSource.CTI_REALM,
                raw_value=raw_val,
                normalized_value=norm_tactic,
                context=self._get_context(content, start, end),
                entity_refs=entity_refs,
                provenance=prov,
                confidence=EvidenceConfidence(),
                quality_flags=[],
                metadata={"mapping_type": "tactic"},
            )
            result.evidence_records.append(ev)

    def _extract_entities(self, content: str, record: RawSourceRecord, result: ExtractionResult) -> None:
        """Extract threat actors, malware, and tools using MITRE alias catalog with false-positive guards."""
        matched_spans: List[Tuple[int, int]] = []

        for alias in self.sorted_aliases:
            alias_clean = alias.strip()
            alias_lower = alias_clean.lower()

            # 1. Ambiguity Guard
            if alias_lower in self.AMBIGUOUS_ALIASES:
                # If present in text, record as skipped ambiguous alias
                pattern = r"\b" + re.escape(alias_clean) + r"\b"
                for m in re.finditer(pattern, content, re.IGNORECASE):
                    result.skipped_items.append(
                        SkippedExtraction(
                            source_record_id=record.source_record_id,
                            source_collection=record.source_collection,
                            source_object_type=record.source_object_type,
                            item_value=m.group(0),
                            reason="ambiguous_alias_filtered",
                            raw_context=self._get_context(content, m.start(), m.end()),
                        )
                    )
                continue

            # 2. Minimum length rule: >= 4 chars unless all-caps acronym (e.g. APT, FIN, UNC)
            if len(alias_clean) < 4 and not alias_clean.isupper():
                continue

            # 3. Case sensitivity guards
            is_multiword = " " in alias_clean or "-" in alias_clean
            has_digits = bool(re.search(r"\d", alias_clean))

            if is_multiword or has_digits:
                pattern = r"\b" + re.escape(alias_clean) + r"\b"
                flags = re.IGNORECASE
            elif alias_clean.isupper():
                # Acronyms must match exact uppercase
                pattern = r"\b" + re.escape(alias_clean) + r"\b"
                flags = 0
            else:
                # Single-word proper names: require exact case match (reject all-lowercase common words)
                pattern = r"\b" + re.escape(alias_clean) + r"\b"
                flags = 0

            for m in re.finditer(pattern, content, flags):
                start = m.start()
                end = m.end()
                raw_val = m.group(0)

                # Skip if span is already part of a longer matched entity span
                if any(m_start <= start and end <= m_end for m_start, m_end in matched_spans):
                    continue

                entity_type_str, canonical_id, canonical_name = self.alias_catalog[alias_clean]

                entity_refs = [
                    EvidenceEntityRef(
                        entity_type=entity_type_str,
                        canonical_id=canonical_id,
                        canonical_value=canonical_name,
                        display_value=f"{canonical_name} ({canonical_id})",
                        aliases=[alias_clean] if alias_clean != canonical_name else [],
                    )
                ]

                matched_spans.append((start, end))

                ev_id = generate_deterministic_evidence_id(
                    source=EvidenceSource.CTI_REALM,
                    source_collection=record.source_collection,
                    source_record_id=record.source_record_id,
                    source_field="content",
                    span=(start, end),
                    raw_value=raw_val,
                )
                prov = self.build_provenance_from_raw(
                    record=record,
                    source_field="content",
                    original_value=raw_val,
                    span_start=start,
                    span_end=end,
                )
                ev = UnifiedEvidenceRecord(
                    evidence_id=ev_id,
                    evidence_role=EvidenceRole.SOURCE_CLAIM,
                    evidence_type=EvidenceType.ENTITY,
                    source=EvidenceSource.CTI_REALM,
                    raw_value=raw_val,
                    normalized_value=canonical_name,
                    context=self._get_context(content, start, end),
                    entity_refs=entity_refs,
                    provenance=prov,
                    confidence=EvidenceConfidence(),
                    quality_flags=[],
                    metadata={"entity_type": entity_type_str},
                )
                result.evidence_records.append(ev)

    @staticmethod
    def _get_context(content: str, start: int, end: int, window: int = 60) -> str:
        ctx_start = max(0, start - window)
        ctx_end = min(len(content), end + window)
        return content[ctx_start:ctx_end].replace("\n", " ").strip()

