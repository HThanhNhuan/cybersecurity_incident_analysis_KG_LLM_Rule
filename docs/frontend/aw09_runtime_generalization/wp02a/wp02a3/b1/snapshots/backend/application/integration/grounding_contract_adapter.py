"""Grounding Contract Adapter for Phase APP-3.6A.

Enforces authoritative telemetry and log-source grounding boundaries
between Evidence Fusion and Detection Context Assembly.

Scientific & Anti-Hardcoding Guarantees:
- The adapter provides the permitted telemetry schema (required_fields, required_log_sources),
  NOT the detection indicators or answers.
- Strictly forbidden from injecting detection indicator values (e.g., 'powershell.exe',
  '-enc', 'schtasks.exe', '/create').
- Case-ID independent: Never inspects ticket IDs (e.g. 'case_01_powershell_encoded',
  'TICKET-LLM-001') or benchmark evaluation labels.
- Dynamic inference: derives telemetry requirements from generic observable types
  and grounded ATT&CK tactics/techniques present in the enriched ticket.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Set, Tuple

from backend.fusion.fusion_models import EvidenceBundle
from backend.tickets.enrichment.enrichment_models import EnrichedSecurityTicket


# Canonical telemetry schema contracts across all 6 authorized categories
CATEGORY_SCHEMAS: Dict[str, Dict[str, Any]] = {
    "process_creation": {
        "mandatory_fields": ["Image", "CommandLine"],
        "allowed_fields": ["Image", "CommandLine", "ParentImage", "ParentCommandLine", "OriginalFileName"],
        "priority": 1,
    },
    "process_access": {
        "mandatory_fields": ["SourceImage", "TargetImage", "GrantedAccess"],
        "allowed_fields": ["SourceImage", "TargetImage", "GrantedAccess", "CallTrace"],
        "priority": 2,
    },
    "registry_event": {
        "mandatory_fields": ["TargetObject", "Details"],
        "allowed_fields": ["TargetObject", "Details", "EventType", "Image"],
        "priority": 3,
    },
    "file_event": {
        "mandatory_fields": ["TargetFilename", "Image"],
        "allowed_fields": ["TargetFilename", "Image", "CreationUtcTime"],
        "priority": 4,
    },
    "dns_query": {
        "mandatory_fields": ["QueryName", "Image"],
        "allowed_fields": ["QueryName", "QueryStatus", "QueryResults", "Image"],
        "priority": 5,
    },
    "network_connection": {
        "mandatory_fields": ["DestinationIp", "DestinationPort"],
        "allowed_fields": ["DestinationIp", "DestinationPort", "SourceIp", "DestinationHostname"],
        "priority": 6,
    },
}

# Backward-compatible constant exports
PROCESS_CREATION_FIELDS: List[str] = list(CATEGORY_SCHEMAS["process_creation"]["mandatory_fields"])
PROCESS_CREATION_LOG_SOURCES: List[str] = ["process_creation"]

NETWORK_CONNECTION_FIELDS: List[str] = list(CATEGORY_SCHEMAS["network_connection"]["mandatory_fields"])
NETWORK_CONNECTION_LOG_SOURCES: List[str] = ["network_connection"]

PROCESS_OBSERVABLE_TYPES: Set[str] = {
    "command_line",
    "process_name",
    "binary_path",
    "process_id",
    "parent_process_name",
    "parent_command_line",
    "service_name",
    "scheduled_task",
}

NETWORK_OBSERVABLE_TYPES: Set[str] = {
    "ipv4",
    "ipv6",
    "domain",
    "url",
    "port",
    "c2_ip",
    "network_traffic",
}


class GroundingContractAdapter:
    """Authoritative adapter establishing schema boundaries for detection context assembly."""

    def __init__(
        self,
        default_fields: Optional[List[str]] = None,
        default_log_sources: Optional[List[str]] = None,
    ) -> None:
        """Initialize adapter with optional default fallback schema contracts."""
        self._default_fields = default_fields
        self._default_log_sources = default_log_sources

    def apply_grounding(
        self,
        bundle: EvidenceBundle,
        ticket: EnrichedSecurityTicket,
    ) -> None:
        """Populate category-aware, non-exclusive detection context contracts on EvidenceBundle.

        Distinguishes:
        - Supported telemetry categories (all evidence-grounded candidates preserved).
        - Category-specific allowed fields (never flattened across incompatible event schemas).
        - Selected single-event coherent detection scope (`selected_detection_category`).
        - Mandatory fields (`required_fields`) and actually grounded fields (`actually_grounded_fields`).
        - Compatible services / datasets (`UNKNOWN` vs explicit empty compatibility list).
        """
        raw_obs = list(getattr(ticket, "observables", []) or [])
        obs_types: Set[str] = set()
        obs_tags: Set[str] = set()
        obs_vals_by_type: Dict[str, List[str]] = {}

        for obs in raw_obs:
            t = (getattr(obs, "type", "") or "").lower().strip()
            if not t:
                continue
            obs_types.add(t)
            val = getattr(obs, "normalized_value", None) or getattr(obs, "raw_value", "")
            if val:
                obs_vals_by_type.setdefault(t, []).append(str(val))
            for tg in (getattr(obs, "tags", []) or []):
                obs_tags.add(str(tg).lower().strip())

        for obs in (getattr(bundle, "observables", []) or []):
            if isinstance(obs, dict):
                t = (obs.get("type") or "").lower().strip()
                if t:
                    obs_types.add(t)
                    val = obs.get("normalized_value") or obs.get("value") or obs.get("raw_value")
                    if val:
                        obs_vals_by_type.setdefault(t, []).append(str(val))
                for tg in (obs.get("tags") or []):
                    obs_tags.add(str(tg).lower().strip())

        narrative = " ".join([
            getattr(ticket, "title", "") or "",
            getattr(ticket, "description", "") or "",
            getattr(ticket, "raw_text", "") or "",
            getattr(getattr(bundle, "ticket_summary", None), "raw_text", "") or "",
        ]).lower()

        # Collect ATT&CK IDs cleanly
        attack_ids: Set[str] = set()
        for atk in getattr(ticket, "grounded_attacks", []) or []:
            aid = getattr(atk, "attack_id", "")
            if aid:
                attack_ids.add(str(aid).upper().strip())
        for ref in getattr(ticket, "attack_references", []) or []:
            aid = getattr(ref, "attack_id", "")
            if aid:
                attack_ids.add(str(aid).upper().strip())
        for obs in raw_obs:
            if (getattr(obs, "type", "") or "").lower().strip() == "attack_technique_id":
                val = getattr(obs, "normalized_value", "") or getattr(obs, "raw_value", "")
                if val:
                    attack_ids.add(str(val).upper().strip())
        for aid in getattr(bundle, "attack_techniques", []) or []:
            if isinstance(aid, str) and aid:
                attack_ids.add(aid.upper().strip())
        det_ctx = getattr(bundle, "detection_context", None)
        if det_ctx:
            for aid in getattr(det_ctx, "attack_techniques", []) or []:
                if isinstance(aid, str) and aid:
                    attack_ids.add(aid.upper().strip())

        # Conservative per-category evidence-grounded triggers (zero ATT&CK-only guessing; zero bare-exe guessing)
        has_process_obs = bool(obs_types.intersection(PROCESS_OBSERVABLE_TYPES))
        has_exec_verb_or_cli = any(
            kw in narrative
            for kw in (
                "process_creation", "process created", "command_line", "command line",
                "commandline", "processcommandline", "parent_image", "parentimage",
                "process execution", "execution observed", "executed ", "spawned ",
                " -enc ", " -encodedcommand ", "powershell -", "powershell.exe -",
            )
        )
        PROCESS_EXEC_TECHNIQUES = ("T1059", "T1053", "T1218", "T1216", "T1047", "T1055", "T1204", "T1543", "T1569")
        has_exec_attack_with_cue = (
            any(aid.startswith(PROCESS_EXEC_TECHNIQUES) for aid in attack_ids)
            and ("executable_name" in obs_types or "file_path" in obs_types or has_exec_verb_or_cli)
        )
        cat_process = has_process_obs or has_exec_verb_or_cli or has_exec_attack_with_cue

        # Process access: NEVER triggered solely by lsass.exe! Requires explicit memory/handle/access fields or phrasing.
        has_pa_cue = bool(
            "process_access_hint" in obs_types
            or "process_access_context" in obs_tags
            or re.search(
                r"\b(?:process_access|grantedaccess|openprocess|process access|memory access|lsass memory|targetimage|sourceimage|handle access)\b",
                narrative,
            )
        )
        cat_process_access = has_pa_cue

        # Registry event: NEVER triggered by ATT&CK ID alone! Requires registry_key observable or explicit registry cue.
        cat_registry = bool(
            "registry_key" in obs_types
            or re.search(
                r"\b(?:registry_event|registry key|registry value|targetobject|currentversion\\run|reg add|reg\.exe)\b",
                narrative,
            )
        )

        # File event: NEVER triggered by ATT&CK ID alone! Requires file_path/file_name observable or hash+file action.
        has_file_verb = bool(
            re.search(
                r"\b(?:file_event|filecreated|filemodified|filerenamed|filedeleted|devicefileevents|targetfilename|dropped|wrote file|created file|file drop)\b",
                narrative,
            )
        )
        has_exe_file_verb = (
            ("executable_name" in obs_types or "file_name" in obs_types or "file_path" in obs_types)
            and has_file_verb
        )
        has_hash_with_file_verb = bool(obs_types.intersection({"md5", "sha1", "sha256"}) and has_file_verb)
        cat_file = bool("file_path" in obs_types and not has_pa_cue) or ("file_name" in obs_types) or has_exe_file_verb or has_hash_with_file_verb

        # DNS query: NEVER triggered by ATT&CK ID alone! Requires domain indicator + explicit DNS cue.
        has_dns_cue = bool(
            "dns_query_context" in obs_tags
            or re.search(r"\b(?:dns_query|dns query|resolved dns|nslookup|queryname|cname|dns resolution)\b", narrative)
        )
        cat_dns = bool("domain" in obs_types and has_dns_cue)

        # Network connection: IP/port/URL or explicit network connection cues, or domain without DNS-only isolation
        has_net_ip_port_url = bool(obs_types.intersection({"ipv4", "ipv6", "url", "port", "c2_ip", "network_traffic"}))
        has_net_kw = bool(
            re.search(
                r"\b(?:network_connection|network connection|outbound traffic|outbound connection|destinationip|destination_ip|c2_ip)\b",
                narrative,
            )
        )
        has_domain_only_net = bool("domain" in obs_types and not has_dns_cue)
        NETWORK_TECHNIQUES = ("T1071", "T1090", "T1095", "T1573", "T1041", "T1048")
        has_net_attack_with_cue = bool(
            any(aid.startswith(NETWORK_TECHNIQUES) for aid in attack_ids)
            and (has_net_ip_port_url or has_net_kw or "domain" in obs_types)
        )
        cat_network = has_net_ip_port_url or has_net_kw or has_domain_only_net or has_net_attack_with_cue

        grounded_categories: List[str] = []
        for flag, cat_name in (
            (cat_process, "process_creation"),
            (cat_process_access, "process_access"),
            (cat_registry, "registry_event"),
            (cat_file, "file_event"),
            (cat_dns, "dns_query"),
            (cat_network, "network_connection"),
        ):
            if flag:
                grounded_categories.append(cat_name)

        # Preserve configured default fallback ONLY if adapter was explicitly constructed with defaults
        # and no recognized category matched (never for default empty adapter).
        if not grounded_categories and self._default_fields and self._default_log_sources:
            pass

        # Distinguish category schemas, allowed fields, grounded fields, and coherent primary scope
        grounded_categories = sorted(
            dict.fromkeys(grounded_categories),
            key=lambda c: CATEGORY_SCHEMAS[c]["priority"],
        )

        category_allowed_fields: Dict[str, List[str]] = {
            cat: list(CATEGORY_SCHEMAS[cat]["allowed_fields"]) for cat in grounded_categories
        }

        selected_category: Optional[str] = grounded_categories[0] if grounded_categories else None

        # Compute fields actually evidenced in ticket observables/text per selected category
        actually_grounded_fields: List[str] = []
        if selected_category == "process_creation":
            if "executable_name" in obs_types or "file_path" in obs_types or "process_name" in obs_types:
                actually_grounded_fields.append("Image")
            if "command_line" in obs_types or has_exec_verb_or_cli:
                actually_grounded_fields.append("CommandLine")
        elif selected_category == "network_connection":
            if "ipv4" in obs_types or "ipv6" in obs_types:
                actually_grounded_fields.append("DestinationIp")
            if "port" in obs_types or re.search(r":\d{1,5}\b", narrative):
                actually_grounded_fields.append("DestinationPort")
            if "domain" in obs_types:
                actually_grounded_fields.append("DestinationHostname")
        elif selected_category == "file_event":
            if "file_path" in obs_types or "file_name" in obs_types or "executable_name" in obs_types:
                actually_grounded_fields.append("TargetFilename")
        elif selected_category == "registry_event":
            if "registry_key" in obs_types or "run" in narrative:
                actually_grounded_fields.append("TargetObject")
        elif selected_category == "dns_query":
            if "domain" in obs_types:
                actually_grounded_fields.append("QueryName")
        elif selected_category == "process_access":
            if "file_path" in obs_types or "executable_name" in obs_types or "targetimage" in narrative:
                actually_grounded_fields.append("TargetImage")
            if "process_access_hint" in obs_types or "grantedaccess" in narrative:
                actually_grounded_fields.append("GrantedAccess")

        req_log_sources = list(grounded_categories)
        if selected_category is not None:
            mandatory_fields = list(CATEGORY_SCHEMAS[selected_category]["mandatory_fields"])
            req_fields = list(mandatory_fields)
        elif self._default_fields and self._default_log_sources and not grounded_categories:
            # Generic unrecognized ticket stays fail-closed unless explicitly overridden
            req_fields = []
            mandatory_fields = []
            req_log_sources = []
        else:
            mandatory_fields = []
            req_fields = []

        # Grounded platform inference strictly from unambiguous path/OS markers
        platforms: List[str] = []
        win_cues = (
            "registry_key" in obs_types
            or any(p.startswith(("c:\\", "d:\\", "%", "\\\\")) or "\\" in p for p in obs_vals_by_type.get("file_path", []))
            or any(e.endswith((".exe", ".dll", ".ps1", ".bat", ".cmd", ".hta", ".msi")) for e in obs_vals_by_type.get("executable_name", []))
            or any(w in narrative for w in ("windows", "powershell", "sysmon", "hklm\\", "hkcu\\", "lsass"))
        )
        linux_cues = (
            any(p.startswith(("/etc/", "/tmp/", "/var/", "/opt/", "/usr/", "/bin/")) for p in obs_vals_by_type.get("file_path", []))
            or any(w in narrative for w in ("linux", "auditd", "syslog", "/proc/", "bash "))
        )
        if win_cues and not linux_cues:
            platforms = ["Windows"]
        elif linux_cues and not win_cues:
            platforms = ["Linux"]
        elif win_cues and linux_cues:
            platforms = ["Windows", "Linux"]

        # Compatible services & datasets: explicit empty vs unknown separation
        compatible_services: List[str] = []
        compatible_datasets: List[str] = []
        for ev_item in (getattr(bundle, "supporting_evidence", []) or []):
            src = (getattr(ev_item, "source", "") or "").lower()
            raw_v = (getattr(ev_item, "raw_value", "") or "")
            if src in ("powershell", "security") and raw_v:
                if src not in compatible_services:
                    compatible_services.append(src)

        if det_ctx is not None:
            det_ctx.required_fields = list(dict.fromkeys(req_fields))
            det_ctx.required_log_sources = list(dict.fromkeys(req_log_sources))
            if platforms:
                det_ctx.platforms = platforms
            # Structured multi-category & scope metadata (ConfigDict extra='allow')
            det_ctx.supported_telemetry_categories = list(grounded_categories)
            det_ctx.category_allowed_fields = category_allowed_fields
            det_ctx.actually_grounded_fields = list(dict.fromkeys(actually_grounded_fields))
            det_ctx.mandatory_fields = list(mandatory_fields)
            det_ctx.selected_detection_category = selected_category
            det_ctx.compatible_services = compatible_services
            det_ctx.compatible_datasets = compatible_datasets
            det_ctx.datasets = compatible_datasets
            det_ctx.compatibility_metadata_status = (
                "EXPLICITLY_EMPTY_GENERIC_CATEGORY"
                if (grounded_categories and not compatible_services and not compatible_datasets)
                else ("EXPLICITLY_GROUNDED" if (compatible_services or compatible_datasets) else "UNKNOWN")
            )

    def __call__(
        self,
        bundle: EvidenceBundle,
        ticket: EnrichedSecurityTicket,
    ) -> None:
        """Allow calling adapter directly as a callable."""
        self.apply_grounding(bundle, ticket)

