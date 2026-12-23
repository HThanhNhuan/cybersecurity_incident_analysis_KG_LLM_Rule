import json
from pathlib import Path
from typing import Dict, List, Optional, Union

# Default path to local STIX enterprise-attack data
DEFAULT_MITRE_PATH = (
    Path(__file__).resolve().parent.parent.parent
    / "datasets"
    / "attack-stix-data"
    / "enterprise-attack"
    / "enterprise-attack.json"
)


class MITREAttackService:
    """Service to load, index, and query MITRE ATT&CK techniques and tactics from local STIX data."""

    def __init__(self, mitre_path: Optional[Union[Path, str]] = None):
        self.mitre_path = Path(mitre_path) if mitre_path else DEFAULT_MITRE_PATH
        self._techniques: Dict[str, dict] = {}
        self._tactics: Dict[str, dict] = {}
        self._loaded: bool = False

    def load_index(self) -> None:
        """Load and index enterprise-attack STIX objects once into memory."""
        if self._loaded:
            return

        if not self.mitre_path.exists():
            raise FileNotFoundError(f"MITRE ATT&CK STIX file not found at: {self.mitre_path}")

        with open(self.mitre_path, "r", encoding="utf-8") as f:
            data = json.load(f)

        # 1. Index tactics first
        for obj in data.get("objects", []):
            if obj.get("type") == "x-mitre-tactic":
                ext_refs = obj.get("external_references", [])
                tactic_id = next(
                    (r.get("external_id") for r in ext_refs if r.get("source_name") == "mitre-attack"),
                    None,
                )
                shortname = obj.get("x_mitre_shortname")
                name = obj.get("name")
                tactic_info = {
                    "id": tactic_id,
                    "shortname": shortname,
                    "name": name,
                    "stix_id": obj.get("id"),
                }
                if tactic_id:
                    self._tactics[tactic_id.upper()] = tactic_info
                if shortname:
                    self._tactics[shortname.lower()] = tactic_info

        # 2. Index techniques (attack-pattern)
        for obj in data.get("objects", []):
            if obj.get("type") == "attack-pattern" and not obj.get("revoked", False):
                ext_refs = obj.get("external_references", [])
                technique_id = next(
                    (r.get("external_id") for r in ext_refs if r.get("source_name") == "mitre-attack"),
                    None,
                )
                if not technique_id:
                    continue

                tactics = []
                for phase in obj.get("kill_chain_phases", []):
                    if phase.get("kill_chain_name") == "mitre-attack":
                        phase_name = phase.get("phase_name", "").lower()
                        t_info = self._tactics.get(phase_name)
                        if t_info:
                            tactics.append(t_info)
                        else:
                            tactics.append({"id": None, "shortname": phase_name, "name": phase_name})

                self._techniques[technique_id.upper()] = {
                    "id": technique_id,
                    "name": obj.get("name", ""),
                    "description": obj.get("description", ""),
                    "stix_id": obj.get("id", ""),
                    "is_subtechnique": obj.get("x_mitre_is_subtechnique", False),
                    "tactics": tactics,
                }

        self._loaded = True

    def technique_exists(self, technique_id: str) -> bool:
        """Check if a technique ID exists in the local MITRE ATT&CK matrix."""
        self.load_index()
        return technique_id.strip().upper() in self._techniques

    def get_technique(self, technique_id: str) -> Optional[dict]:
        """Get structured metadata for a technique by its ID."""
        self.load_index()
        return self._techniques.get(technique_id.strip().upper())

    def technique_matches_name(self, technique_id: str, technique_name: str) -> bool:
        """Verify whether a candidate technique name matches the official MITRE ATT&CK name."""
        tech = self.get_technique(technique_id)
        if not tech or not technique_name:
            return False

        official_name = tech["name"].lower().strip()
        query_name = technique_name.lower().strip()

        # Direct exact or substring match
        if query_name in official_name or official_name in query_name:
            return True

        # Token overlap match (handles naming variations like "Rename System Utilities" vs "Rename Legitimate Utilities")
        clean_official = official_name.replace(":", " ").replace("-", " ").replace("/", " ")
        clean_query = query_name.replace(":", " ").replace("-", " ").replace("/", " ")
        official_tokens = set(clean_official.split())
        query_tokens = set(clean_query.split())

        stopwords = {"the", "and", "or", "to", "for", "in", "of", "a", "an", "is"}
        official_tokens -= stopwords
        query_tokens -= stopwords

        if official_tokens and query_tokens:
            overlap = len(official_tokens & query_tokens)
            if overlap >= min(len(query_tokens), 2):
                return True

        return False

    def get_tactics_for_technique(self, technique_id: str) -> List[dict]:
        """Return list of tactic dicts (id, shortname, name) associated with this technique."""
        tech = self.get_technique(technique_id)
        if not tech:
            return []
        return tech.get("tactics", [])

