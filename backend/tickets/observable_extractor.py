"""Deterministic IOC / Observable extraction for ST-1."""

import re
from typing import List, Optional, Set, Tuple
from typing import Any, List, Optional, Set, Tuple
from pydantic import BaseModel, Field

from backend.services.normalization_service import NormalizationService
from backend.tickets.ticket_models import RawSecurityTicketInput, SubmittedObservable


class RawCandidateObservable(BaseModel):
    """Raw unnormalized observable candidate extracted from ticket input."""
    claimed_type: str = Field(
        ...,
        description=(
            "Inferred candidate type: ipv4, ipv6, domain, url, hash, cve, attack_technique_id, email, "
            "file_path, executable_name, file_name, registry_key, command_line, process_access_hint, submitted."
        ),
    )
    raw_value: str = Field(..., description="Raw string value extracted verbatim.")
    extraction_source: str = Field(..., description="Extraction origin: raw_text, source_url, analyst_note, or submitted.")
    char_span: Optional[Tuple[int, int]] = Field(default=None, description="Start and end character offsets in source text.")
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    tags: List[str] = Field(default_factory=list)


class ObservableExtractor:
    """Extracts candidate observables from raw text, URLs, analyst notes, and submitted lists."""

    def __init__(self, config: Optional[Any] = None) -> None:
        self.config = config

    # Defensive URL patterns (supports hxxp, hxxps, fxp, brackets around dots or colons)
    URL_PATTERN = re.compile(
        r"(?:(?:hxxps?|https?|ftp|fxp)(?::|\[:\])//[^\s<>'\"{}|\\^`]+)",
        re.IGNORECASE,
    )

    # IPv4 Pattern including defanged dots: 198[.]51[.]100[.]25, 198(.)51(.)100(.)25, 198[dot]51[dot]100[dot]25, [198.51.100.25]
    IPV4_DEFANGED_PATTERN = re.compile(
        r"(?:\[\s*)?\b(?:\d{1,3}(?:\[\.\]|\(\.\)|\[dot\]|\(dot\)|\.)\d{1,3}(?:\[\.\]|\(\.\)|\[dot\]|\(dot\)|\.)\d{1,3}(?:\[\.\]|\(\.\)|\[dot\]|\(dot\)|\.)\d{1,3})\b(?:\s*\])?",
        re.IGNORECASE,
    )

    # IPv6 Pattern (standard and compressed, using boundary lookaround for colon support)
    IPV6_PATTERN = re.compile(
        r"(?<![0-9a-zA-Z:])(?:"
        r"::1|"
        r"(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}|"
        r"(?:[0-9a-fA-F]{1,4}:){1,7}:|"
        r"::(?:[0-9a-fA-F]{1,4}:){0,6}[0-9a-fA-F]{1,4}|"
        r"(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}|"
        r"(?:[0-9a-fA-F]{1,4}:){1,5}(?::[0-9a-fA-F]{1,4}){1,2}|"
        r"(?:[0-9a-fA-F]{1,4}:){1,4}(?::[0-9a-fA-F]{1,4}){1,3}|"
        r"(?:[0-9a-fA-F]{1,4}:){1,3}(?::[0-9a-fA-F]{1,4}){1,4}|"
        r"(?:[0-9a-fA-F]{1,4}:){1,2}(?::[0-9a-fA-F]{1,4}){1,5}|"
        r"[0-9a-fA-F]{1,4}:(?::[0-9a-fA-F]{1,4}){1,6}|"
        r"fe80:(?::[0-9a-fA-F]{0,4}){0,4}%[0-9a-zA-Z]+|"
        r"::(?:ffff(?::0{1,4})?:)?(?:[0-9]{1,3}\.){3}[0-9]{1,3}"
        r")(?![0-9a-zA-Z:])",
        re.IGNORECASE,
    )

    # Hashes: SHA256 (64 hex), SHA1 (40 hex), MD5 (32 hex)
    SHA256_PATTERN = re.compile(r"\b([0-9a-fA-F]{64})\b")
    SHA1_PATTERN = re.compile(r"\b([0-9a-fA-F]{40})\b")
    MD5_PATTERN = re.compile(r"\b([0-9a-fA-F]{32})\b")

    # CVE: CVE-YYYY-NNNN...
    CVE_PATTERN = re.compile(r"\bCVE[-_\s]*(\d{4})[-_\s]*(\d{4,})\b", re.IGNORECASE)

    # MITRE ATT&CK Technique ID: Txxxx or Txxxx.xxx (literal syntax only)
    ATTACK_ID_PATTERN = re.compile(r"\b(T\d{4}(?:\.\d{3})?)\b", re.IGNORECASE)

    # Defanged and standard domains
    DOMAIN_PATTERN = re.compile(
        r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(?:\[\.\]|\(\.\)|\[dot\]|\(dot\)|\.))+[a-zA-Z]{2,24}\b",
        re.IGNORECASE,
    )

    # Email
    EMAIL_PATTERN = re.compile(
        r"\b[a-zA-Z0-9._%+\-]+(?:\[@\]|@)[a-zA-Z0-9.\-]+(?:\.|\(\.\)|\[\.\]|\[dot\]|\(dot\))[a-zA-Z]{2,}\b",
        re.IGNORECASE,
    )

    # Registry keys (Windows hive prefixes)
    REGISTRY_KEY_PATTERN = re.compile(
        r"\b(?:HKLM|HKCU|HKCR|HKU|HKCC|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKEY_CLASSES_ROOT|HKEY_USERS|HKEY_CURRENT_CONFIG)\\[^\s,;\"'<>`]+",
        re.IGNORECASE,
    )

    # Windows and Unix filesystem paths
    WIN_FILE_PATH_PATTERN = re.compile(
        r"(?:[A-Za-z]:\\|%[A-Za-z0-9_()]+%\\|\\\\[A-Za-z0-9_.\-]+\\)[^\s,;\"'<>|*?\r\n]+",
        re.IGNORECASE,
    )
    UNIX_FILE_PATH_PATTERN = re.compile(
        r"(?:(?<=^)|(?<=[\s(\[\"'=]))/(?:etc|tmp|var|opt|usr|bin|sbin|home|root|mnt|srv|dev|proc|lib|boot)/[^\s,;\"'<>\r\n]+",
    )

    # Explicit key=value telemetry cues (command line & process access)
    COMMAND_LINE_ASSIGN_PATTERN = re.compile(
        r"\b(?:ProcessCommandLine|CommandLine)\s*[:=]\s*(?:\"([^\r\n\"]+)\"|'([^\r\n']+)'|([^\r\n;]+))",
        re.IGNORECASE,
    )
    PROCESS_ACCESS_MASK_PATTERN = re.compile(
        r"\bGrantedAccess\s*[:=]\s*(0x[0-9a-fA-F]{1,8}|\d+)\b",
        re.IGNORECASE,
    )

    _EXECUTABLE_SUFFIXES: Set[str] = {
        "exe", "dll", "bin", "msi", "apk", "bat", "cmd", "ps1", "vbs", "vbe",
        "jse", "wsf", "wsh", "scr", "cpl", "hta", "ps1xml", "psm1", "jar",
        "so", "dylib", "sys", "elf",
    }
    _NETWORK_CTX_KEYWORDS: Tuple[str, ...] = (
        "http://", "https://", "hxxp", "dns", "nslookup", "query", "resolved",
        "contacted", "connected", "c2", "beacon", "domain", "url", "host",
        "redirect", "lookup", "callback",
    )
    _DNS_CTX_KEYWORDS: Tuple[str, ...] = (
        "dns", "nslookup", "queryname", "dns query", "resolved", "cname", "txt record", "mx record",
    )
    _FILE_EXEC_CTX_KEYWORDS: Tuple[str, ...] = (
        "file", "dropped", "downloaded", "wrote", "created", "renamed", "deleted",
        "archive", "unzip", "extract", "chmod", "bash ", "sh ", "./", "script",
        "executed", "execution", "ran ", "payload", "binary", "spawned",
    )

    @staticmethod
    def _has_local_negation(text: str, span_start: int, span_end: Optional[int] = None) -> bool:
        """Detect clause-local negation immediately preceding or following an extracted token."""
        if span_start > 0:
            window = text[max(0, span_start - 48) : span_start]
            clause = re.split(r"[,;\n]|(?:\.(?=\s|$))", window)[-1]
            if re.search(
                r"(?:^|[\s(])(?:not|no|never|without|neither|nor|excluded|false\s+positive|ruled\s+out)(?=$|\s)",
                clause,
                re.IGNORECASE,
            ):
                return True
        if span_end is not None and span_end < len(text):
            after_win = text[span_end : min(len(text), span_end + 48)]
            after_clause = re.split(r"[,;\n]|(?:\.(?=\s|$))", after_win)[0]
            if re.search(
                r"\b(?:was\s+not|were\s+not|did\s+not|not\s+observed|not\s+executed|not\s+modified|ruled\s+out|false\s+positive)\b",
                after_clause,
                re.IGNORECASE,
            ):
                return True
        return False

    @staticmethod
    def _trim_span_and_value(text: str, start: int, end: int, strip_chars: str = ".,;:()[]'\"") -> Tuple[str, Tuple[int, int]]:
        """Trim surrounding punctuation from raw match while keeping char_span exactly aligned with raw_value."""
        raw_match = text[start:end]
        val = raw_match.strip(strip_chars)
        if not val:
            return raw_match, (start, end)
        start_offset = raw_match.find(val)
        actual_start = start + start_offset
        actual_end = actual_start + len(val)
        return val, (actual_start, actual_end)

    def extract_from_text(self, text: Optional[str], source_label: str = "raw_text") -> List[RawCandidateObservable]:
        """Extract all candidate observables from unstructured text preserving character spans."""
        if not text or not text.strip():
            return []

        candidates: List[RawCandidateObservable] = []
        covered_spans: Set[Tuple[int, int]] = set()

        def _overlaps_covered(start: int, end: int) -> bool:
            return any(not (end <= s or start >= e) for s, e in covered_spans)

        # 1. URLs first (to prevent URL hostnames from being double-extracted as loose domains)
        for m in self.URL_PATTERN.finditer(text):
            val, span = self._trim_span_and_value(text, m.start(), m.end())
            candidates.append(
                RawCandidateObservable(
                    claimed_type="url",
                    raw_value=val,
                    extraction_source=source_label,
                    char_span=span,
                    confidence=1.0,
                )
            )
            covered_spans.add(span)

        # 2. IPv4
        for m in self.IPV4_DEFANGED_PATTERN.finditer(text):
            val, span = self._trim_span_and_value(text, m.start(), m.end())
            if not _overlaps_covered(*span):
                candidates.append(
                    RawCandidateObservable(
                        claimed_type="ipv4",
                        raw_value=val,
                        extraction_source=source_label,
                        char_span=span,
                        confidence=1.0,
                    )
                )
                covered_spans.add(span)

        # 3. IPv6
        for m in self.IPV6_PATTERN.finditer(text):
            val, span = self._trim_span_and_value(text, m.start(), m.end(), strip_chars=".,;()[]'\"")
            if not _overlaps_covered(*span):
                candidates.append(
                    RawCandidateObservable(
                        claimed_type="ipv6",
                        raw_value=val,
                        extraction_source=source_label,
                        char_span=span,
                        confidence=1.0,
                    )
                )
                covered_spans.add(span)

        # 4. Hashes (longest to shortest to prevent sub-string matching)
        for m in self.SHA256_PATTERN.finditer(text):
            span = (m.start(1), m.end(1))
            if not _overlaps_covered(*span):
                candidates.append(
                    RawCandidateObservable(
                        claimed_type="sha256",
                        raw_value=m.group(1),
                        extraction_source=source_label,
                        char_span=span,
                        confidence=1.0,
                    )
                )
                covered_spans.add(span)

        for m in self.SHA1_PATTERN.finditer(text):
            span = (m.start(1), m.end(1))
            if not _overlaps_covered(*span):
                candidates.append(
                    RawCandidateObservable(
                        claimed_type="sha1",
                        raw_value=m.group(1),
                        extraction_source=source_label,
                        char_span=span,
                        confidence=1.0,
                    )
                )
                covered_spans.add(span)

        for m in self.MD5_PATTERN.finditer(text):
            span = (m.start(1), m.end(1))
            if not _overlaps_covered(*span):
                candidates.append(
                    RawCandidateObservable(
                        claimed_type="md5",
                        raw_value=m.group(1),
                        extraction_source=source_label,
                        char_span=span,
                        confidence=1.0,
                    )
                )
                covered_spans.add(span)

        # 5. CVEs
        for m in self.CVE_PATTERN.finditer(text):
            val, span = self._trim_span_and_value(text, m.start(), m.end())
            if not _overlaps_covered(*span):
                candidates.append(
                    RawCandidateObservable(
                        claimed_type="cve",
                        raw_value=val,
                        extraction_source=source_label,
                        char_span=span,
                        confidence=1.0,
                    )
                )
                covered_spans.add(span)

        # 6. ATT&CK Technique IDs (syntax-level only)
        for m in self.ATTACK_ID_PATTERN.finditer(text):
            span = (m.start(1), m.end(1))
            if not _overlaps_covered(*span):
                candidates.append(
                    RawCandidateObservable(
                        claimed_type="attack_technique_id",
                        raw_value=m.group(1),  # Verbatim text preserves exact substring equality
                        extraction_source=source_label,
                        char_span=span,
                        confidence=1.0,
                    )
                )
                covered_spans.add(span)

        # 7. Email
        for m in self.EMAIL_PATTERN.finditer(text):
            val, span = self._trim_span_and_value(text, m.start(), m.end())
            if not _overlaps_covered(*span):
                candidates.append(
                    RawCandidateObservable(
                        claimed_type="email",
                        raw_value=val,
                        extraction_source=source_label,
                        char_span=span,
                        confidence=1.0,
                    )
                )
                covered_spans.add(span)

        # 7b. Registry keys
        for m in self.REGISTRY_KEY_PATTERN.finditer(text):
            val, span = self._trim_span_and_value(text, m.start(), m.end())
            if val and not _overlaps_covered(*span):
                candidates.append(
                    RawCandidateObservable(
                        claimed_type="registry_key",
                        raw_value=val,
                        extraction_source=source_label,
                        char_span=span,
                        confidence=1.0,
                    )
                )
                covered_spans.add(span)

        # 7c. Explicit Windows & Unix file paths (covers embedded basenames cleanly)
        for pat in (self.WIN_FILE_PATH_PATTERN, self.UNIX_FILE_PATH_PATTERN):
            for m in pat.finditer(text):
                val, span = self._trim_span_and_value(text, m.start(), m.end())
                if val and not _overlaps_covered(*span):
                    # Preserve optional process_access context tag if TargetImage/SourceImage label precedes it
                    prefix_win = text[max(0, span[0] - 20):span[0]].lower()
                    pa_tags = ["process_access_context"] if any(k in prefix_win for k in ("targetimage", "sourceimage")) else []
                    candidates.append(
                        RawCandidateObservable(
                            claimed_type="file_path",
                            raw_value=val,
                            extraction_source=source_label,
                            char_span=span,
                            confidence=1.0,
                            tags=pa_tags,
                        )
                    )
                    covered_spans.add(span)

        # 7d. Explicit key=value CommandLine & GrantedAccess cues (never cover entire span so IOCs inside stay extractable)
        for m in self.COMMAND_LINE_ASSIGN_PATTERN.finditer(text):
            g_idx = 1 if m.group(1) else (2 if m.group(2) else 3)
            raw_group = m.group(g_idx) or ""
            cmd_val = raw_group.strip()
            if cmd_val:
                lead_ws = len(raw_group) - len(raw_group.lstrip())
                c_start = m.start(g_idx) + lead_ws
                candidates.append(
                    RawCandidateObservable(
                        claimed_type="command_line",
                        raw_value=cmd_val,
                        extraction_source=source_label,
                        char_span=(c_start, c_start + len(cmd_val)),
                        confidence=0.95,
                    )
                )

        for m in self.PROCESS_ACCESS_MASK_PATTERN.finditer(text):
            val, span = self._trim_span_and_value(text, m.start(), m.end())
            if val and not _overlaps_covered(*span):
                candidates.append(
                    RawCandidateObservable(
                        claimed_type="process_access_hint",
                        raw_value=val,
                        extraction_source=source_label,
                        char_span=span,
                        confidence=0.95,
                    )
                )
                covered_spans.add(span)

        # 8. Context-aware Domain / Executable / File Name classification
        for m in self.DOMAIN_PATTERN.finditer(text):
            val, span = self._trim_span_and_value(text, m.start(), m.end())
            if _overlaps_covered(*span):
                continue

            low_val = val.lower()
            ext = low_val.rsplit(".", 1)[-1] if "." in low_val else ""
            has_defang = any(tok in low_val for tok in ("[.]", "(.)", "[dot]", "(dot)"))
            raw_before = text[max(0, span[0] - 56):span[0]]
            raw_after = text[span[1]:min(len(text), span[1] + 40)]
            # Bound context at clause delimiters (comma, semicolon, newline) so adjacent clauses
            # do not bleed across mixed-context narratives (e.g. "unzip archive.zip, then DNS lookup beacon.sh").
            clause_before = re.split(r"[,;\n]", raw_before)[-1]
            clause_after = re.split(r"[,;\n]", raw_after)[0]
            ctx_around = f"{clause_before} {clause_after}".lower()
            has_port_suffix = span[1] < len(text) and text[span[1]:span[1] + 1] == ":" and (
                span[1] + 1 < len(text) and text[span[1] + 1:span[1] + 2].isdigit()
            )
            has_net_ctx = has_port_suffix or any(kw in ctx_around for kw in self._NETWORK_CTX_KEYWORDS)
            has_dns_ctx = any(kw in ctx_around for kw in self._DNS_CTX_KEYWORDS)
            has_file_ctx = any(kw in ctx_around for kw in self._FILE_EXEC_CTX_KEYWORDS)

            if has_defang:
                c_type = "domain"
                c_tags = ["dns_query_context"] if has_dns_ctx else []
            elif ext in NormalizationService.NON_TLD_FILE_EXTENSIONS:
                # Strict non-TLD suffix: classify as executable_name or file_name rather than invalid domain
                c_type = "executable_name" if ext in self._EXECUTABLE_SUFFIXES else "file_name"
                c_tags = ["strict_file_extension"]
            elif ext in NormalizationService.DUAL_USE_TLD_EXTENSIONS:
                # Dual-use real TLD (.sh, .zip, etc.): never use blacklist as absolute domain rejection
                if has_file_ctx and not has_net_ctx and not has_dns_ctx:
                    c_type = "file_name"
                    c_tags = ["ambiguous_tld_or_filename", "file_context"]
                else:
                    c_type = "domain"
                    c_tags = ["ambiguous_tld_or_filename"]
                    if has_dns_ctx:
                        c_tags.append("dns_query_context")
            else:
                c_type = "domain"
                c_tags = ["dns_query_context"] if has_dns_ctx else []

            candidates.append(
                RawCandidateObservable(
                    claimed_type=c_type,
                    raw_value=val,
                    extraction_source=source_label,
                    char_span=span,
                    confidence=1.0,
                    tags=c_tags,
                )
            )
            covered_spans.add(span)

        for c in candidates:
            if c.char_span is not None and self._has_local_negation(text, c.char_span[0], c.char_span[1]):
                if "negated_observation" not in c.tags:
                    c.tags.append("negated_observation")

        return candidates

    def extract_from_submitted(self, submitted_observables: List[SubmittedObservable]) -> List[RawCandidateObservable]:
        """Convert submitted observables into raw candidate records for pipeline normalization."""
        candidates: List[RawCandidateObservable] = []
        for so in submitted_observables:
            val = so.value.strip()
            if not val:
                continue
            candidates.append(
                RawCandidateObservable(
                    claimed_type=so.type.lower(),
                    raw_value=val,
                    extraction_source="submitted",
                    char_span=None,
                    confidence=so.confidence if so.confidence is not None else 1.0,
                    tags=list(so.tags),
                )
            )
        for c in candidates:
            if c.char_span is not None and self._has_local_negation(text, c.char_span[0]):
                if "negated_observation" not in c.tags:
                    c.tags.append("negated_observation")

        return candidates

    def extract_all(self, raw_input: RawSecurityTicketInput) -> List[RawCandidateObservable]:
        """Orchestrate candidate observable extraction across all input channels following deterministic priority.

        Deterministic priority policy:
        1. source_url (contextual reference)
        2. submitted_observables (explicit analyst/extension submissions)
        3. raw_text (extracted narrative indicators)
        4. analyst_note (analyst notes text)
        """
        candidates: List[RawCandidateObservable] = []

        # 1. Source URL (if provided as dedicated field)
        if raw_input.source_url:
            s_url = raw_input.source_url.strip()
            if self.config and getattr(self.config, "max_source_url_length", 0) > 0:
                s_url = s_url[: self.config.max_source_url_length]
            if s_url:
                candidates.append(
                    RawCandidateObservable(
                        claimed_type="url",
                        raw_value=s_url,
                        extraction_source="source_url",
                        char_span=None,
                        confidence=1.0,
                    )
                )

        # 2. Submitted Observables (high-priority analyst/extension submissions)
        if raw_input.submitted_observables:
            submitted = raw_input.submitted_observables
            if self.config and getattr(self.config, "max_submitted_observables", 0) > 0:
                submitted = submitted[: self.config.max_submitted_observables]
            candidates.extend(self.extract_from_submitted(submitted))

        # 3. Raw Text / Narrative
        if raw_input.raw_text:
            text = raw_input.raw_text
            if self.config and getattr(self.config, "max_raw_text_length", 0) > 0:
                text = text[: self.config.max_raw_text_length]
            candidates.extend(self.extract_from_text(text, source_label="raw_text"))

        # 4. Analyst Note
        if raw_input.analyst_note:
            note = raw_input.analyst_note
            if self.config and getattr(self.config, "max_analyst_note_length", 0) > 0:
                note = note[: self.config.max_analyst_note_length]
            candidates.extend(self.extract_from_text(note, source_label="analyst_note"))

        return candidates
