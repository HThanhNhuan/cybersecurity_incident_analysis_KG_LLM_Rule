"""Deterministic Observable Normalizer, Defanger, Validator, and Deduplicator for ST-1."""

import ipaddress
import re
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse, urlunparse

from backend.services.entity_resolution_service import K8S_API_GROUPS
from backend.services.normalization_service import NormalizationService
from backend.tickets.observable_extractor import RawCandidateObservable
from backend.tickets.ticket_models import (
    NetworkScope,
    NormalizedObservable,
    ObservableOccurrence,
    ObservableRole,
    ValidationStatus,
)


class ObservableNormalizer:
    """Refangs, validates, annotates, and deduplicates candidate security observables."""

    # Pre-compiled IPv4 documentation subnets (RFC 5737)
    DOC_NETS_V4 = [
        ipaddress.IPv4Network("192.0.2.0/24"),
        ipaddress.IPv4Network("198.51.100.0/24"),
        ipaddress.IPv4Network("203.0.113.0/24"),
    ]
    # IPv6 documentation subnet (RFC 3849)
    DOC_NET_V6 = ipaddress.IPv6Network("2001:db8::/32")

    @classmethod
    def refang_text(cls, raw: str) -> Tuple[str, List[str]]:
        """Apply deterministic defensive CTI refanging to a raw observable string."""
        actions: List[str] = []
        val = raw.strip()

        # 1. Scheme refanging: hxxps -> https, hxxp -> http, fxp -> ftp
        if re.match(r"^hxxps?://", val, re.IGNORECASE):
            val = re.sub(r"^hxxps://", "https://", val, flags=re.IGNORECASE)
            val = re.sub(r"^hxxp://", "http://", val, flags=re.IGNORECASE)
            actions.append("refang_scheme")
        elif re.match(r"^fxp://", val, re.IGNORECASE):
            val = re.sub(r"^fxp://", "ftp://", val, flags=re.IGNORECASE)
            actions.append("refang_scheme")

        # 2. Bracketed colons: [:]// -> :// or [:] -> :
        if "[:]//" in val or "[:]" in val:
            val = val.replace("[:]//", "://").replace("[:]", ":")
            actions.append("refang_colon")

        # 3. Bracketed/parenthesized dots: [.], (.), {\.}, [dot], (dot)
        if any(marker in val.lower() for marker in ("[.]", "(.)", "{\\.}", "[dot]", "(dot)")):
            val = re.sub(r"\[dot\]", ".", val, flags=re.IGNORECASE)
            val = re.sub(r"\(dot\)", ".", val, flags=re.IGNORECASE)
            val = val.replace("[.]", ".").replace("(.)", ".").replace("{\\.}", ".")
            actions.append("refang_dot")

        # 4. Bracketed at-sign: [@], (@)
        if "[@]" in val or "(@)" in val:
            val = val.replace("[@]", "@").replace("(@)", "@")
            actions.append("refang_at")

        # 5. Stripped surrounding brackets from IP/host: [198.51.100.25] -> 198.51.100.25
        if val.startswith("[") and val.endswith("]") and not ("::" in val or val.count(":") >= 2):
            val = val[1:-1].strip()
            actions.append("strip_brackets")

        return val, actions

    @classmethod
    def normalize_ipv4(cls, raw: str) -> Tuple[str, NetworkScope, List[str]]:
        """Validate and normalize IPv4 address, determining network scope."""
        refanged, actions = cls.refang_text(raw)
        try:
            ip = ipaddress.IPv4Address(refanged)
        except ValueError as e:
            raise ValueError(f"Invalid IPv4 address '{raw}': {e}") from e

        # Determine scope
        if ip.is_loopback:
            scope = NetworkScope.LOOPBACK
        elif any(ip in net for net in cls.DOC_NETS_V4):
            scope = NetworkScope.DOCUMENTATION
        elif ip.is_link_local:
            scope = NetworkScope.LINK_LOCAL
        elif ip.is_private:
            scope = NetworkScope.PRIVATE
        elif ip.is_reserved:
            scope = NetworkScope.RESERVED
        elif ip.is_global:
            scope = NetworkScope.PUBLIC
        else:
            scope = NetworkScope.OTHER

        return str(ip), scope, actions

    @classmethod
    def normalize_ipv6(cls, raw: str) -> Tuple[str, NetworkScope, List[str]]:
        """Validate and normalize IPv6 address, determining network scope."""
        refanged, actions = cls.refang_text(raw)
        try:
            ip = ipaddress.IPv6Address(refanged)
        except ValueError as e:
            raise ValueError(f"Invalid IPv6 address '{raw}': {e}") from e

        # Determine scope
        if ip.is_loopback:
            scope = NetworkScope.LOOPBACK
        elif ip in cls.DOC_NET_V6:
            scope = NetworkScope.DOCUMENTATION
        elif ip.is_link_local:
            scope = NetworkScope.LINK_LOCAL
        elif ip.is_private:
            scope = NetworkScope.PRIVATE
        elif ip.is_reserved:
            scope = NetworkScope.RESERVED
        elif ip.is_global:
            scope = NetworkScope.PUBLIC
        else:
            scope = NetworkScope.OTHER

        return str(ip), scope, actions

    @classmethod
    def normalize_domain(cls, raw: str) -> Tuple[str, List[str]]:
        """Validate and normalize domain name, strictly rejecting filenames, timestamps, and K8s schemas."""
        refanged, actions = cls.refang_text(raw)
        val = refanged.strip().lower()

        # Reject empty
        if not val:
            raise ValueError("Domain cannot be empty.")

        # Reject ISO timestamps/dates (e.g. 2026-10-14T08:30:22Z)
        if re.match(r"^\d{4}-\d{2}-\d{2}", val):
            raise ValueError(f"Invalid domain '{raw}': ISO date/timestamp token.")

        # Reject pure numeric floats / number sequences
        if re.match(r"^\d+(?:\.\d+)+$", val):
            raise ValueError(f"Invalid domain '{raw}': numeric sequence/float, not a domain.")

        # Extract hostname if accidentally provided as full URL or path
        if "://" in val:
            parsed = urlparse(val)
            val = parsed.hostname or val
        elif "/" in val:
            val = val.split("/")[0]

        # Strip port if present
        if ":" in val:
            parts = val.split(":", 1)
            if parts[1].isdigit():
                val = parts[0]
            else:
                raise ValueError(f"Invalid domain '{raw}': invalid colon/port format.")

        # Strip trailing dot
        val = val.rstrip(".")

        # Reject structural filenames (e.g. chrome-update.exe, payload.dll, setup.bin)
        if NormalizationService.is_structural_filename(val):
            raise ValueError(f"Invalid domain '{raw}': filename artifact, not a domain.")

        # Reject Kubernetes API groups and schemas (e.g. authorization.k8s.io, rbac.authorization.k8s.io)
        if val.endswith(".k8s.io") or val.endswith(".kubernetes.io"):
            if val in K8S_API_GROUPS or any(val.endswith("." + g) for g in K8S_API_GROUPS):
                raise ValueError(f"Invalid domain '{raw}': Kubernetes API group/schema identifier, not a network domain.")

        # Validate FQDN structure
        if not re.match(r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}$", val):
            raise ValueError(f"Invalid domain format '{raw}'.")

        return val, actions

    @classmethod
    def normalize_url(cls, raw: str) -> Tuple[str, Optional[str], List[str]]:
        """Validate and normalize URL, refanging defensive schemes/dots and deriving domain."""
        refanged, actions = cls.refang_text(raw)
        val = refanged.strip()

        # Parse URL
        parsed = urlparse(val)
        scheme = (parsed.scheme or "http").lower()
        if scheme not in ("http", "https", "ftp"):
            raise ValueError(f"Invalid or unsupported URL scheme in '{raw}'.")

        netloc = (parsed.netloc or "").lower()
        if not netloc and parsed.path and "/" in parsed.path:
            parts = parsed.path.split("/", 1)
            netloc = parts[0].lower()
            path = "/" + parts[1]
        else:
            path = parsed.path

        if not netloc:
            raise ValueError(f"Could not extract valid hostname from URL '{raw}'.")

        # Validate netloc / hostname
        host = netloc.split(":")[0]
        derived_domain: Optional[str] = None

        # Check if host is IP
        is_ip = False
        try:
            ipaddress.ip_address(host)
            is_ip = True
        except ValueError:
            pass

        if not is_ip:
            try:
                norm_d, _ = cls.normalize_domain(host)
                derived_domain = norm_d
            except ValueError as e:
                raise ValueError(f"Invalid hostname in URL '{raw}': {e}") from e

        # Reconstruct canonical URL (dropping fragment)
        normalized_url = urlunparse((scheme, netloc, path, parsed.params, parsed.query, ""))
        return normalized_url, derived_domain, actions

    @classmethod
    def normalize_hash(cls, raw: str, claimed_type: Optional[str] = None) -> Tuple[str, str, List[str]]:
        """Validate and normalize cryptographic hash (MD5=32, SHA1=40, SHA256=64 hex chars)."""
        actions: List[str] = []
        val = re.sub(r"\s+", "", raw).lower()

        if not re.match(r"^[0-9a-f]+$", val):
            raise ValueError(f"Invalid hexadecimal hash '{raw}': contains non-hex characters.")

        length = len(val)
        actual_type: str
        if length == 32:
            actual_type = "md5"
        elif length == 40:
            actual_type = "sha1"
        elif length == 64:
            actual_type = "sha256"
        else:
            raise ValueError(f"Invalid hash length {length} for '{raw}'. Expected 32 (MD5), 40 (SHA1), or 64 (SHA256).")

        # Check if claimed type matches actual length
        if claimed_type and claimed_type in ("md5", "sha1", "sha256"):
            if claimed_type != actual_type:
                actions.append(f"reclassified_hash_type:{claimed_type}->{actual_type}")

        return val, actual_type, actions

    @classmethod
    def normalize_cve(cls, raw: str) -> Tuple[str, List[str]]:
        """Validate and normalize CVE identifier to uppercase CVE-YYYY-NNNN..."""
        refanged, actions = cls.refang_text(raw)
        val = re.sub(r"[\u2010-\u2015\ufffd\-]+", "-", refanged).strip().upper()
        match = re.search(r"CVE\s*-\s*(\d{4})\s*-\s*(\d{4,})", val)
        if not match:
            raise ValueError(f"Invalid CVE format '{raw}'. Expected CVE-YYYY-NNNN.")

        return f"CVE-{match.group(1)}-{match.group(2)}", actions

    @classmethod
    def normalize_attack_technique_id(cls, raw: str) -> Tuple[str, List[str]]:
        """Validate and normalize MITRE ATT&CK technique identifier syntax."""
        val = raw.strip().upper()
        match = re.search(r"\b(T\d{4}(?:\.\d{3})?)\b", val)
        if not match:
            raise ValueError(f"Invalid MITRE ATT&CK technique format '{raw}'. Expected Txxxx or Txxxx.xxx.")

        return match.group(1), []

    @classmethod
    def normalize_email(cls, raw: str) -> Tuple[str, List[str]]:
        """Validate and normalize email address."""
        refanged, actions = cls.refang_text(raw)
        val = refanged.strip().lower()
        if not re.match(r"^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$", val):
            raise ValueError(f"Invalid email address format '{raw}'.")

        return val, actions

    def normalize_candidate(
        self, candidate: RawCandidateObservable
    ) -> Tuple[Optional[NormalizedObservable], Optional[NormalizedObservable], Optional[str]]:
        """Normalize a candidate observable.

        Returns:
            Tuple of (normalized_observable, derived_domain_observable_if_any, rejection_reason_if_any)
        """
        c_type = candidate.claimed_type.lower()
        raw = candidate.raw_value
        is_source_ctx = candidate.extraction_source == "source_url"

        try:
            # 1. URL
            if c_type == "url":
                norm_val, derived_dom, actions = self.normalize_url(raw)
                primary = NormalizedObservable(
                    type="url",
                    raw_value=raw,
                    normalized_value=norm_val,
                    extraction_source=candidate.extraction_source,
                    char_span=candidate.char_span,
                    confidence=candidate.confidence,
                    validation_status=ValidationStatus.VALID,
                    normalization_actions=actions,
                    role=ObservableRole.SOURCE_CONTEXT if is_source_ctx else ObservableRole.INDICATOR,
                    occurrences=[
                        ObservableOccurrence(
                            source=candidate.extraction_source,
                            raw_value=raw,
                            char_span=candidate.char_span,
                            confidence=candidate.confidence,
                        )
                    ],
                    tags=list(candidate.tags),
                )
                secondary: Optional[NormalizedObservable] = None
                if derived_domain_name := derived_dom:
                    secondary = NormalizedObservable(
                        type="domain",
                        raw_value=derived_domain_name,
                        normalized_value=derived_domain_name,
                        extraction_source=f"derived_from_{candidate.extraction_source}",
                        char_span=None,
                        confidence=candidate.confidence,
                        validation_status=ValidationStatus.VALID,
                        normalization_actions=["derived_from_url"],
                        role=ObservableRole.SOURCE_CONTEXT if is_source_ctx else ObservableRole.DERIVED_INDICATOR,
                        occurrences=[
                            ObservableOccurrence(
                                source=f"derived_from_{candidate.extraction_source}",
                                raw_value=raw,
                                char_span=candidate.char_span,
                                confidence=candidate.confidence,
                            )
                        ],
                        tags=["derived_domain"],
                    )
                return primary, secondary, None

            # 2. IPv4
            if c_type in ("ipv4", "ip"):
                norm_val, scope, actions = self.normalize_ipv4(raw)
                obs = NormalizedObservable(
                    type="ipv4",
                    raw_value=raw,
                    normalized_value=norm_val,
                    extraction_source=candidate.extraction_source,
                    char_span=candidate.char_span,
                    confidence=candidate.confidence,
                    validation_status=ValidationStatus.VALID,
                    normalization_actions=actions,
                    network_scope=scope,
                    role=ObservableRole.SOURCE_CONTEXT if is_source_ctx else ObservableRole.INDICATOR,
                    occurrences=[
                        ObservableOccurrence(
                            source=candidate.extraction_source,
                            raw_value=raw,
                            char_span=candidate.char_span,
                            confidence=candidate.confidence,
                        )
                    ],
                    tags=list(candidate.tags),
                )
                return obs, None, None

            # 3. IPv6
            if c_type == "ipv6":
                norm_val, scope, actions = self.normalize_ipv6(raw)
                obs = NormalizedObservable(
                    type="ipv6",
                    raw_value=raw,
                    normalized_value=norm_val,
                    extraction_source=candidate.extraction_source,
                    char_span=candidate.char_span,
                    confidence=candidate.confidence,
                    validation_status=ValidationStatus.VALID,
                    normalization_actions=actions,
                    network_scope=scope,
                    role=ObservableRole.SOURCE_CONTEXT if is_source_ctx else ObservableRole.INDICATOR,
                    occurrences=[
                        ObservableOccurrence(
                            source=candidate.extraction_source,
                            raw_value=raw,
                            char_span=candidate.char_span,
                            confidence=candidate.confidence,
                        )
                    ],
                    tags=list(candidate.tags),
                )
                return obs, None, None

            # 4. Domain
            if c_type == "domain":
                norm_val, actions = self.normalize_domain(raw)
                obs = NormalizedObservable(
                    type="domain",
                    raw_value=raw,
                    normalized_value=norm_val,
                    extraction_source=candidate.extraction_source,
                    char_span=candidate.char_span,
                    confidence=candidate.confidence,
                    validation_status=ValidationStatus.VALID,
                    normalization_actions=actions,
                    role=ObservableRole.SOURCE_CONTEXT if is_source_ctx else ObservableRole.INDICATOR,
                    occurrences=[
                        ObservableOccurrence(
                            source=candidate.extraction_source,
                            raw_value=raw,
                            char_span=candidate.char_span,
                            confidence=candidate.confidence,
                        )
                    ],
                    tags=list(candidate.tags),
                )
                return obs, None, None

            # 5. Hashes
            if c_type in ("sha256", "sha1", "md5", "hash"):
                norm_val, actual_type, actions = self.normalize_hash(raw, claimed_type=c_type)
                obs = NormalizedObservable(
                    type=actual_type,
                    raw_value=raw,
                    normalized_value=norm_val,
                    extraction_source=candidate.extraction_source,
                    char_span=candidate.char_span,
                    confidence=candidate.confidence,
                    validation_status=ValidationStatus.VALID,
                    normalization_actions=actions,
                    role=ObservableRole.SOURCE_CONTEXT if is_source_ctx else ObservableRole.INDICATOR,
                    occurrences=[
                        ObservableOccurrence(
                            source=candidate.extraction_source,
                            raw_value=raw,
                            char_span=candidate.char_span,
                            confidence=candidate.confidence,
                        )
                    ],
                    tags=list(candidate.tags),
                )
                return obs, None, None

            # 6. CVE
            if c_type == "cve":
                norm_val, actions = self.normalize_cve(raw)
                obs = NormalizedObservable(
                    type="cve",
                    raw_value=raw,
                    normalized_value=norm_val,
                    extraction_source=candidate.extraction_source,
                    char_span=candidate.char_span,
                    confidence=candidate.confidence,
                    validation_status=ValidationStatus.VALID,
                    normalization_actions=actions,
                    role=ObservableRole.SOURCE_CONTEXT if is_source_ctx else ObservableRole.INDICATOR,
                    occurrences=[
                        ObservableOccurrence(
                            source=candidate.extraction_source,
                            raw_value=raw,
                            char_span=candidate.char_span,
                            confidence=candidate.confidence,
                        )
                    ],
                    tags=list(candidate.tags),
                )
                return obs, None, None

            # 7. ATT&CK Technique ID
            if c_type in ("attack_technique_id", "attack_id", "mitre_technique"):
                norm_val, actions = self.normalize_attack_technique_id(raw)
                obs = NormalizedObservable(
                    type="attack_technique_id",
                    raw_value=raw,
                    normalized_value=norm_val,
                    extraction_source=candidate.extraction_source,
                    char_span=candidate.char_span,
                    confidence=candidate.confidence,
                    validation_status=ValidationStatus.VALID,
                    normalization_actions=actions,
                    role=ObservableRole.ATTACK_REFERENCE,
                    occurrences=[
                        ObservableOccurrence(
                            source=candidate.extraction_source,
                            raw_value=raw,
                            char_span=candidate.char_span,
                            confidence=candidate.confidence,
                        )
                    ],
                    tags=list(candidate.tags),
                )
                return obs, None, None

            # 8. Email
            if c_type == "email":
                norm_val, actions = self.normalize_email(raw)
                obs = NormalizedObservable(
                    type="email",
                    raw_value=raw,
                    normalized_value=norm_val,
                    extraction_source=candidate.extraction_source,
                    char_span=candidate.char_span,
                    confidence=candidate.confidence,
                    validation_status=ValidationStatus.VALID,
                    normalization_actions=actions,
                    role=ObservableRole.SOURCE_CONTEXT if is_source_ctx else ObservableRole.INDICATOR,
                    occurrences=[
                        ObservableOccurrence(
                            source=candidate.extraction_source,
                            raw_value=raw,
                            char_span=candidate.char_span,
                            confidence=candidate.confidence,
                        )
                    ],
                    tags=list(candidate.tags),
                )
                return obs, None, None

            # 8b. Typed executable_name, file_name, file_path, registry_key, command_line, process_access_hint
            if c_type in ("executable_name", "file_name", "file_path", "registry_key", "command_line", "process_access_hint"):
                clean_val = raw.strip().strip("\"'")
                if not clean_val:
                    raise ValueError(f"Empty value for observable type '{c_type}'.")
                if c_type in ("executable_name", "file_name"):
                    norm_val = clean_val.lower()
                elif c_type == "registry_key":
                    if not re.match(r"^(?:hklm|hkcu|hkcr|hku|hkcc|hkey_[a-z_]+)\\", clean_val, re.IGNORECASE):
                        raise ValueError(f"Invalid registry_key '{raw}': missing recognized Windows hive prefix.")
                    norm_val = clean_val
                else:
                    norm_val = clean_val
                obs = NormalizedObservable(
                    type=c_type,
                    raw_value=raw,
                    normalized_value=norm_val,
                    extraction_source=candidate.extraction_source,
                    char_span=candidate.char_span,
                    confidence=candidate.confidence,
                    validation_status=ValidationStatus.VALID,
                    normalization_actions=["typed_context_extraction"],
                    role=ObservableRole.SOURCE_CONTEXT if is_source_ctx else ObservableRole.INDICATOR,
                    occurrences=[
                        ObservableOccurrence(
                            source=candidate.extraction_source,
                            raw_value=raw,
                            char_span=candidate.char_span,
                            confidence=candidate.confidence,
                        )
                    ],
                    tags=list(candidate.tags),
                )
                return obs, None, None

            # Fallback for submitted generic types: attempt auto-detection
            if c_type == "submitted":
                # Try IPv4
                try:
                    norm_val, scope, actions = self.normalize_ipv4(raw)
                    return (
                        NormalizedObservable(
                            type="ipv4",
                            raw_value=raw,
                            normalized_value=norm_val,
                            extraction_source="submitted",
                            confidence=candidate.confidence,
                            validation_status=ValidationStatus.VALID,
                            normalization_actions=actions,
                            network_scope=scope,
                            role=ObservableRole.INDICATOR,
                            occurrences=[ObservableOccurrence(source="submitted", raw_value=raw, confidence=candidate.confidence)],
                            tags=list(candidate.tags),
                        ),
                        None,
                        None,
                    )
                except ValueError:
                    pass

                # Try Hash
                try:
                    norm_val, actual_type, actions = self.normalize_hash(raw)
                    return (
                        NormalizedObservable(
                            type=actual_type,
                            raw_value=raw,
                            normalized_value=norm_val,
                            extraction_source="submitted",
                            confidence=candidate.confidence,
                            validation_status=ValidationStatus.VALID,
                            normalization_actions=actions,
                            role=ObservableRole.INDICATOR,
                            occurrences=[ObservableOccurrence(source="submitted", raw_value=raw, confidence=candidate.confidence)],
                            tags=list(candidate.tags),
                        ),
                        None,
                        None,
                    )
                except ValueError:
                    pass

                # Try Domain
                try:
                    norm_val, actions = self.normalize_domain(raw)
                    return (
                        NormalizedObservable(
                            type="domain",
                            raw_value=raw,
                            normalized_value=norm_val,
                            extraction_source="submitted",
                            confidence=candidate.confidence,
                            validation_status=ValidationStatus.VALID,
                            normalization_actions=actions,
                            role=ObservableRole.INDICATOR,
                            occurrences=[ObservableOccurrence(source="submitted", raw_value=raw, confidence=candidate.confidence)],
                            tags=list(candidate.tags),
                        ),
                        None,
                        None,
                    )
                except ValueError:
                    pass

            return None, None, f"Unsupported or unrecognizable observable type '{c_type}' for value '{raw}'."

        except ValueError as err:
            return None, None, str(err)

    def deduplicate(
        self, observables: List[NormalizedObservable]
    ) -> Tuple[List[NormalizedObservable], int]:
        """Deduplicate observables by (type, normalized_value) while merging all source occurrences and tags."""
        dedup_map: Dict[Tuple[str, str], NormalizedObservable] = {}
        collapsed_count = 0

        role_priority = {
            ObservableRole.INDICATOR: 4,
            ObservableRole.DERIVED_INDICATOR: 3,
            ObservableRole.ATTACK_REFERENCE: 2,
            ObservableRole.SOURCE_CONTEXT: 1,
        }

        for obs in observables:
            key = (obs.type, obs.normalized_value)
            if key not in dedup_map:
                dedup_map[key] = obs
            else:
                collapsed_count += 1
                existing = dedup_map[key]

                # Merge occurrences
                existing.occurrences.extend(obs.occurrences)

                # Merge tags
                combined_tags = set(existing.tags).union(obs.tags)
                existing.tags = sorted(combined_tags)

                # Merge normalization actions
                combined_actions = set(existing.normalization_actions).union(obs.normalization_actions)
                existing.normalization_actions = sorted(combined_actions)

                # Maximize confidence
                existing.confidence = max(existing.confidence, obs.confidence)

                # Update extraction source if multiple
                sources = set(o.source for o in existing.occurrences)
                existing.extraction_source = ",".join(sorted(sources))

                # Role priority: preserve most specific actionable role
                if role_priority.get(obs.role, 0) > role_priority.get(existing.role, 0):
                    existing.role = obs.role

        return list(dedup_map.values()), collapsed_count

