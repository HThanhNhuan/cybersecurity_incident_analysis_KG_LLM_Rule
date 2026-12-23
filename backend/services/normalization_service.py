import ipaddress
import re
from urllib.parse import urlparse, urlunparse


class NormalizationService:
    """Service providing canonical normalization for Cyber Threat Intelligence entities and indicators."""

    # Unambiguous non-TLD file extensions (executables, libraries, scripts, documents, code).
    # Real ICANN/ccTLD extensions (.sh, .zip, .mov, .ai, .app, .dev, .io, .py, .rs, etc.) MUST NOT
    # be unconditionally rejected via suffix blacklists; context-aware extraction/normalizer logic
    # disambiguates file vs domain usage.
    NON_TLD_FILE_EXTENSIONS = {
        "exe", "dll", "bin", "msi", "apk", "bat", "cmd", "ps1", "vbs", "vbe",
        "jse", "wsf", "wsh", "scr", "cpl", "lnk", "reg", "hta", "ps1xml", "psm1",
        "jar", "so", "dylib", "sys", "iso", "img", "elf", "cpp", "c", "h",
        "json", "xml", "txt", "log", "cfg", "ini", "conf", "yaml", "yml",
        "csv", "pdf", "docx", "xlsx"
    }
    # Extensions that are BOTH real DNS TLDs and common local file/script/archive suffixes
    DUAL_USE_TLD_EXTENSIONS = {"sh", "zip", "mov", "py", "rs", "pl"}
    # Backward compatibility alias
    KNOWN_FILE_EXTENSIONS = NON_TLD_FILE_EXTENSIONS

    @staticmethod
    def is_structural_filename(value: str) -> bool:
        """
        Check if a string has structural characteristics of a filename rather than a domain:
        - Contains underscores, path separators, or spaces
        - Ends with an unambiguous non-TLD file extension (e.g. .exe, .dll, .bin)
        """
        val = value.strip().lower()
        if not val:
            return False
        # Underscores are valid in filenames, but INVALID in FQDN hostnames
        if "_" in val or "/" in val or "\\" in val or " " in val:
            return True
        if "." in val:
            ext = val.rsplit(".", 1)[-1]
            if ext in NormalizationService.NON_TLD_FILE_EXTENSIONS:
                return True
        return False

    @staticmethod
    def normalize_domain(value: str) -> str:
        """
        Normalize domain name:
        - Lowercase
        - Strip whitespace
        - Reject ISO timestamp strings
        - Remove trailing dot (e.g. 'example.com.' -> 'example.com')
        - Extract FQDN if full URL or path was passed accidentally
        - Strip port if present (only if valid numeric port)
        - Reject structural filenames (underscores, path separators, non-TLD file extensions)
        - Preserve valid modern TLD domains (e.g. .zip, .io)
        """
        val = value.strip().lower()
        if not val:
            raise ValueError("Domain value cannot be empty.")

        # Reject ISO timestamps / date strings before any colon splitting
        if re.match(r"^\d{4}-\d{2}-\d{2}", val):
            raise ValueError(f"Invalid domain '{value}': looks like an ISO date/timestamp, not a domain.")

        # If full URL with scheme was provided, extract hostname
        if "://" in val:
            parsed = urlparse(val)
            val = parsed.hostname or val
        elif "/" in val:
            # e.g., 'example.com/path'
            val = val.split("/")[0]

        # Strip port if present (e.g., 'example.com:8080')
        if ":" in val:
            parts = val.split(":", 1)
            if parts[1].isdigit():
                val = parts[0]
            else:
                raise ValueError(f"Invalid domain '{value}': invalid port or colon format.")

        # Strip trailing dots
        val = val.rstrip(".")

        if not val:
            raise ValueError(f"Could not extract valid domain from: '{value}'")

        # Reject structural filenames (underscores, path separators, non-TLD file extensions)
        if NormalizationService.is_structural_filename(val):
            raise ValueError(f"Invalid domain '{value}': represents a filename or invalid hostname.")

        # Validate domain structure: must have at least one dot, valid labels, and valid TLD
        if not re.match(r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}$", val):
            raise ValueError(f"Invalid domain format '{value}'.")

        return val

    @staticmethod
    def normalize_url(value: str) -> str:
        """
        Normalize URL:
        - Lowercase scheme and hostname
        - Remove fragment (#section)
        - Preserve path, params, and query
        - Strip whitespace
        """
        val = value.strip()
        if not val:
            raise ValueError("URL value cannot be empty.")

        parsed = urlparse(val)
        scheme = (parsed.scheme or "http").lower()
        netloc = (parsed.netloc or "").lower()

        # Handle scheme-less URLs like 'example.com/path'
        if not netloc and parsed.path and "/" in parsed.path:
            parts = parsed.path.split("/", 1)
            netloc = parts[0].lower()
            path = "/" + parts[1]
        else:
            path = parsed.path

        # Drop fragment, reconstruct canonical URL
        normalized = urlunparse((scheme, netloc, path, parsed.params, parsed.query, ""))
        return normalized

    @staticmethod
    def normalize_ipv4(value: str) -> str:
        """
        Normalize IPv4 address:
        - Validate using ipaddress module
        - Return canonical dotted-quad string
        """
        val = value.strip()
        try:
            ip = ipaddress.IPv4Address(val)
            return str(ip)
        except ValueError as e:
            raise ValueError(f"Invalid IPv4 address '{value}': {e}") from e

    @staticmethod
    def normalize_hash(value: str) -> str:
        """
        Normalize cryptographic hash:
        - Lowercase
        - Remove internal whitespace
        - Validate hexadecimal format
        """
        val = re.sub(r"\s+", "", value).lower()
        if not re.match(r"^[0-9a-f]+$", val):
            raise ValueError(f"Invalid hexadecimal hash '{value}'.")
        return val

    @staticmethod
    def identify_hash_type(value: str) -> str:
        """Identify hash algorithm based on hex length."""
        val = NormalizationService.normalize_hash(value)
        length = len(val)
        if length == 32:
            return "md5"
        if length == 40:
            return "sha1"
        if length == 64:
            return "sha256"
        return "hash"

    @staticmethod
    def normalize_cve(value: str) -> str:
        """
        Normalize CVE identifier:
        - Normalize unicode hyphens/dashes to standard '-'
        - Convert to uppercase
        - Format strictly as CVE-YYYY-NNNN...
        """
        # Replace unicode dashes (en-dash \u2013, em-dash \u2014, replacement char \ufffd)
        val = re.sub(r"[\u2010-\u2015\ufffd\-]+", "-", value).strip().upper()
        match = re.search(r"CVE\s*-\s*(\d{4})\s*-\s*(\d+)", val)
        if not match:
            raise ValueError(f"Invalid CVE format '{value}'. Expected CVE-YYYY-NNNN.")
        return f"CVE-{match.group(1)}-{match.group(2)}"

    @staticmethod
    def normalize_attack_technique(value: str) -> str:
        """
        Normalize MITRE ATT&CK technique:
        - Uppercase
        - Validate Txxxx or Txxxx.xxx format
        """
        val = value.strip().upper()
        match = re.search(r"\b(T\d{4}(?:\.\d{3})?)\b", val)
        if not match:
            raise ValueError(f"Invalid MITRE ATT&CK technique '{value}'. Expected Txxxx or Txxxx.xxx.")
        return match.group(1)

    @staticmethod
    def normalize_entity_text(value: str) -> str:
        """
        Normalize generic entity textual name:
        - Strip leading/trailing whitespace
        - Collapse consecutive spaces
        - Lowercase for canonical key generation
        """
        return re.sub(r"\s+", " ", value).strip().lower()

